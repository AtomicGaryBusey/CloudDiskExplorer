"""Archives as volumes (cdexp/archive/): zip, tar (plain, gzip, bzip2, xz), single compressed files, 7z, cab and RAR;
and inner: sources (a disk image inside an archive, an archive inside a file system).

Fixtures: tests/fixtures/archives/ from make-archives.py (archives.json says what each holds), and
tests/fixtures/archives/libarchive/ (libarchive's own test archives; libarchive.json, see its README).
"""

import contextlib
import gzip
import os
import hashlib
import http.server
import threading
import io
import json
import random
import re
import shutil
import struct
import subprocess
import zipfile
import zlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from cdexp import cli, files, index
from cdexp.archive import ArchiveError, external, open_archive, recognize
from cdexp.archive.check import check
from cdexp.archive.stream import CHECKPOINT, Decompressed, gzip_member
from cdexp.blob import LocalDisk, RemoteDisk
from cdexp.disk import get_volume, volumes

from test_cli import run
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)
import fixturecopy

HERE = Path(__file__).parent / "fixtures" / "archives"
MANIFEST = json.loads((HERE / "archives.json").read_text(encoding="utf-8"))
CORPUS = json.loads((HERE / "libarchive" / "libarchive.json").read_text(encoding="utf-8"))
EXTERNAL = bool(external.bsdtar() or shutil.which("7zz") or shutil.which("7z"))
WHEN = 1714979289


_OPENED: list = []


def _open(path, mode="rb"):
    """An archive's file for open_archive (which has no close of its own), closed when the test ends."""
    fh = open(path, mode)
    _OPENED.append(fh)
    return fh


def _read(fs, member) -> bytes:
    """A member's bytes, its handle closed (a RAR member's is a temporary file)."""
    with fs.open(member) as fh:
        return fh.read()


@pytest.fixture(autouse=True)
def _close_archive_files():
    yield
    while _OPENED:
        _OPENED.pop().close()


def _indexed(path: Path, tmp_path: Path):
    disk = cli.open_any(str(path))   # as the CLI opens it: split sets are found from their first part
    volume = get_volume(disk, "0")
    db = tmp_path / f"{path.name.replace('/', '_')}.db"
    index.build_index(volume, disk, db, log=lambda *_: None)
    return disk, volume, index.open_index(db)


def _fields(out: str) -> dict:
    """`cdexp stat` output as {label: value} (labels and values are separated by two or more spaces)."""
    return dict(re.split(r"\s{2,}", line.strip(), maxsplit=1) for line in out.splitlines() if re.search(r"\S\s{2,}\S", line))


def _contents(volume, disk, row) -> bytes:
    out = io.BytesIO()
    files.extract(volume, disk, row, out)
    return out.getvalue()


@pytest.mark.parametrize("names, found", [(["WINDOWS/PREFETCH/CMD.EXE-1.pf", "WINDOWS/inf/a.log"], True), (["USERS/Ann/ntuser.DAT", "WINDOWS/Prefetch.old/a", "windows/inf/A.LOG"], True),
                                          (["WINDOWS/INF/A.LOG", "usr/bin/env"], False)])
def test_paths_ignore_case_in_an_archive_of_files_from_windows(tmp_path, names, found):
    """`prefetch` on a zip with /WINDOWS/PREFETCH said that /Windows/Prefetch was not found."""
    with zipfile.ZipFile(tmp_path / "a.zip", "w") as archive:
        for name in names:
            archive.writestr(name, b"x")
    _, _, idx = _indexed(tmp_path / "a.zip", tmp_path)
    real = next(f"/{name}" for name in names if name.lower().endswith("a.log"))
    assert [row["path"] for row in idx.lookup_all("/Windows/INF/a.log")] == ([real] if found else [])
    assert [row["path"] for row in idx.lookup_all(real)] == [real]
    plan = " ".join(row[3] for row in idx.db.execute("EXPLAIN QUERY PLAN SELECT 1 FROM entries WHERE name COLLATE NOCASE IN ('a', 'b')"))
    assert "USING" in plan and "INDEX" in plan, plan
    idx.db.execute("UPDATE meta SET value = 'ext' WHERE key = 'fs_type'")
    assert idx.lookup_all("/Windows/INF/a.log") == []


def test_an_analysis_finds_its_folder_in_such_an_archive(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "disks.json")
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    with zipfile.ZipFile(tmp_path / "a.zip", "w") as archive:
        archive.writestr("WINDOWS/PREFETCH/CMD.EXE-12345678.pf", b"x" * 100)
    run(capsys, "add", "z", str(tmp_path / "a.zip"))
    said = " ".join(run(capsys, "prefetch", "z"))
    assert "not found" not in said and "/WINDOWS/PREFETCH/CMD.EXE-12345678.pf" in said


@pytest.mark.parametrize("name", sorted(MANIFEST))
def test_fixture_archives_list_and_read(name, tmp_path):
    if name == "ppmd.7z" and not EXTERNAL:
        pytest.skip("PPMd is read through bsdtar or 7-Zip")
    if name == "ppmd.7z" and os.name == "nt" and not external.seven_zip():
        # Windows' own tar.exe skips its non-ASCII member ("empty or unreadable filename"): only 7-Zip reads it
        # (Windows x64's Azure VM, stock)
        pytest.skip("on Windows, PPMd with a non-ASCII member name needs 7-Zip (tar.exe cannot convert the name)")
    disk, volume, idx = _indexed(HERE / name, tmp_path)
    assert volume.fs_type == "archive"
    want = MANIFEST[name]
    rows = {r["path"]: r for r in idx.db.execute("SELECT * FROM entries") if r["path"] != "/"}
    assert set(rows) == set(want), name
    for path, expect in want.items():
        row = rows[path]
        assert row["kind"] == expect["kind"], path
        if expect.get("link"):
            assert row["link"] == expect["link"], path
        if expect.get("encrypted"):
            with pytest.raises(files.ContentsUnavailable, match="encrypted"):
                files.open_entry(volume, row)
        elif "sha256" in expect:
            data = _contents(volume, disk, row)
            assert hashlib.sha256(data).hexdigest() == expect["sha256"], path
            assert row["size"] == len(data), path


@pytest.mark.parametrize("name", sorted(CORPUS))
def test_libarchive_corpus(name):
    want = CORPUS[name]
    with open(HERE / "libarchive" / name, "rb") as fh:
        if "error" in want:
            with pytest.raises(ArchiveError) as caught:
                open_archive(fh).entries()
            assert str(caught.value) == want["error"]
            return
        fs = open_archive(fh)
        assert fs.summary() == want["summary"]
        got = {e.path: e for e in fs.entries()}
        assert set(got) == set(want["entries"])
        for path, expect in want["entries"].items():
            member = got[path]
            assert member.kind == expect["kind"] and member.link == expect.get("link"), path
            if "sha256" not in expect and "error" not in expect:
                continue
            through_tool = "BCJ2" in member.info.get("method", "")
            if through_tool and not EXTERNAL:
                continue
            try:
                with fs.open(fs.entry(member.ref)) as member_fh:
                    data = member_fh.read()
            except ArchiveError as exc:
                assert expect.get("error") and str(exc).startswith(expect["error"]), path
                continue
            assert hashlib.sha256(data).hexdigest() == expect["sha256"], path
            crc = member.info.get("crc32")
            if crc is not None and not member.hardlink:
                assert zlib.crc32(data) == crc, path


def test_zip_details(tmp_path, capsys):
    basic = HERE / "basic.zip"
    cli.main(["stat", str(basic), "/readme.txt"])
    got = _fields(capsys.readouterr().out)
    # NTFS extra field: modified, accessed and created, to 100 ns (the fixture's times, rounded to 100 ns)
    assert got["created"] == "2024-05-05T07:08:09.1234567Z" and got["accessed"] == "2024-05-06T07:08:10.1234567Z"
    assert got["modified"] == "2024-05-06T07:08:09.1234567Z"
    assert got["compression"] == "deflate" and got["CRC-32"] == f"{zlib.crc32(b'hello archive' + bytes([10])):08x}"
    assert got["made on"] == "Unix"
    cli.main(["stat", str(basic), "/link"])
    got = _fields(capsys.readouterr().out)
    assert got["link"] == "readme.txt" and got["mode"].startswith("lrwxrwxrwx")
    cli.main(["info", str(basic)])
    assert "archive" in capsys.readouterr().out
    tricky = open_archive(_open(HERE / "tricky.zip", "rb"))
    assert "1024 bytes before it" in tricky.summary()
    by_path = {m.path: m for m in tricky.entries()}
    assert dict(tricky.details(by_path["/abs.txt"]))["note"] == "stored with an absolute path"
    assert dict(tricky.details(by_path["/win/path.txt"]))["note"] == "stored with drive C:"
    assert dict(tricky.details(by_path["/dup.txt;1"]))["copies"] == "copy 1 of 2 stored with this path"
    assert dict(tricky.details(by_path["/secret.txt"]))["encrypted"] == "ZipCrypto (traditional PKWARE)"
    assert "implied by the paths below it" in dict(tricky.details(by_path["/deep/a"]))["note"]
    names = open_archive(_open(HERE / "names.zip", "rb"))
    assert dict(names.details(names.lookup("/utf8-é.txt")))["note"] == "name in UTF-8 without the UTF-8 flag"


def test_tar_details_and_one_member_without_the_list(capsys):
    cli.main(["stat", str(HERE / "pax.tar"), "/readme.txt"])
    got = _fields(capsys.readouterr().out)
    assert got["accessed"].startswith("2024-05-06T07:09:09.5000000Z")   # pax atime, with its fraction
    assert got["changed (metadata)"].startswith("2024-05-06T07:08:09.2500000Z")
    assert got["owner"] == "analyst (1000):staff (1000)" and got["mode"] == "-rw-r--r-- (0644)"
    cli.main(["stat", str(HERE / "gnu.tar"), "/hard.txt"])
    assert _fields(capsys.readouterr().out)["hard link to"] == "readme.txt"
    cli.main(["stat", str(HERE / "gnu.tar"), "/dev/null"])
    assert _fields(capsys.readouterr().out)["note"] == "character device 0,0"
    # A member by its ref (its header offset) in a fresh reader: no listing of the others needed.
    fs = open_archive(_open(HERE / "pax.tar.gz", "rb"))
    ref = next(m.ref for m in open_archive(_open(HERE / "pax.tar.gz", "rb")).members() if m.stored == "docs/notes.txt")
    member = fs.entry(ref)
    assert fs._members is None and member.stored == "docs/notes.txt"
    assert hashlib.sha256(_read(fs, member)).hexdigest() == MANIFEST["pax.tar.gz"]["/docs/notes.txt"]["sha256"]
    concat = open_archive(_open(HERE / "concat.tar.gz", "rb"))
    concat.entries()
    assert concat.fh.members == 2 and "2 concatenated gzip streams" in concat.describe()


def test_sparse_tar_reads_holes_as_zeros(tmp_path):
    fs = open_archive(_open(HERE / "sparse.tar", "rb"))
    member = fs.entries()[0]
    assert member.info["method"].startswith("sparse")
    data = _read(fs, member)
    assert data[:5] == b"start" and data[-3:] == b"end" and not data[5:-3].strip(b"\0")


def test_tar_hard_links_have_the_contents_extraction_gives(tmp_path):
    """The member stored last at that path before the link, through a link to a link, "./b" being "b" (tar -x of
    these members on macOS gave the same). The first member of the name was read, with the last one's size."""
    import tarfile

    path = tmp_path / "links.tar"
    with tarfile.open(path, "w") as tar:
        def add(name, data=None, link=None):
            info = tarfile.TarInfo(name)
            if link is None:
                info.size = len(data)
            else:
                info.type, info.linkname = tarfile.LNKTYPE, link
            tar.addfile(info, io.BytesIO(data or b""))

        add("l0", link="late")
        add("a", b"the first copy")
        add("l1", link="a")
        add("a", b"second")
        add("l2", link="a")
        add("a", b"third, the longest copy")
        add("l3", link="l2")
        add("./b", b"bee")
        add("l4", link="b")
        add("l5", link="/b")
        add("a", link="b")
        add("l6", link="a")
        add("late", b"late")
        add("self", link="self")
    fs = open_archive(_open(path))
    found = {m.path: m for m in fs.entries()}
    want = {"/l1": b"the first copy", "/l2": b"second", "/l3": b"second", "/l4": b"bee", "/l5": b"bee", "/a": b"bee",
            "/l6": b"bee", "/l0": b"late"}
    assert {p: (found[p].size, _read(fs, found[p])) for p in want} == {p: (len(d), d) for p, d in want.items()}
    assert "stored after it" in found["/l0"].info["note"] and "note" not in found["/l1"].info
    with pytest.raises(ArchiveError, match="not in the archive"):
        fs.open(found["/self"])
    fresh = open_archive(_open(path))                   # one member read by its ref, with no list yet
    assert _read(fresh, fresh.entry(found["/l3"].ref)) == b"second"


def test_7z_crcs_and_methods():
    seen = set()
    for name in ("solid.7z", "nonsolid.7z", "deflate.7z", "copy.7z", "bcj-lzma.7z"):
        fs = open_archive(_open(HERE / name, "rb"))
        seen.add(fs.summary())
        for m in fs.entries():
            if m.kind == "file" and m.info.get("crc32") is not None:
                assert zlib.crc32(fs.open(m).read()) == m.info["crc32"], (name, m.path)
    assert any("solid" in s for s in seen) and any("LZMA" in s and "BCJ" in s for s in seen)
    with pytest.raises(ArchiveError, match="file list is encrypted"):
        open_archive(_open(HERE / "encrypted-names.7z", "rb"))


def test_recognize_leaves_disks_alone():
    assert recognize(io.BytesIO(random.Random(1).randbytes(1 << 16))) is None
    assert recognize(io.BytesIO(b"\0" * 4096)) is None
    floppy = gzip.decompress((HERE.parent / "floppy-1440.img.gz").read_bytes())
    assert recognize(io.BytesIO(floppy)) is None


def test_hostile_counts_and_damage():
    # a 7z header claiming more files than it has bytes: refused at once, not allocated
    header = bytes([0x01, 0x05]) + bytes([0xFF]) + b"\xff" * 8
    start = struct.pack("<QQI", 0, len(header), zlib.crc32(header))
    archive = b"7z\xbc\xaf\x27\x1c\x00\x04" + struct.pack("<I", zlib.crc32(start)) + start + header
    with pytest.raises(ArchiveError):
        open_archive(io.BytesIO(archive)).entries()
    # a zip cut short: the end record is gone, and what is left of its directory is read
    whole = open_archive(io.BytesIO((HERE / "basic.zip").read_bytes()), "zip")
    fs = open_archive(io.BytesIO((HERE / "basic.zip").read_bytes()[:-30]), "zip")
    assert sorted(m.stored for m in fs.members()) == sorted(m.stored for m in whole.members())
    assert "the end of the archive is missing" in fs.problems[0]
    # a gzip stream cut short: read as far as it goes, and marked
    fs = open_archive(io.BytesIO((HERE / "notes.txt.gz").read_bytes()[:-500]))
    member, = fs.entries()
    assert "ends before its end mark" in member.info["cut"] and "cut short" in fs.problems[0]


def test_decompressed_keeps_zlib_states(tmp_path):
    rnd = random.Random(5)
    data = bytes(rnd.getrandbits(8) for _ in range(1 << 16)) * ((3 * CHECKPOINT) // (1 << 16) + 1)
    packed = tmp_path / "big.gz"
    packed.write_bytes(gzip.compress(data, compresslevel=1, mtime=0))
    stream = Decompressed(_open(packed, "rb"), 0, None, gzip_member, multi="gzip")
    assert stream.size == len(data)
    assert len(stream._points) >= 3   # states kept on the way through
    for offset in (len(data) - 100, 5, 2 * CHECKPOINT + 17, CHECKPOINT - 3):
        stream.seek(offset)
        assert stream.read(64) == data[offset:offset + 64]


def test_remote_zip_lists_from_its_end(range_server, tmp_path):
    rnd = random.Random(9)
    big = tmp_path / "remote.zip"
    with zipfile.ZipFile(big, "w", zipfile.ZIP_STORED) as z:
        for n in range(40):
            z.writestr(f"part{n:02d}.bin", rnd.randbytes(256 << 10))
    url = range_server(big)
    disk = RemoteDisk(url, cache_dir=tmp_path / "cache")
    volume = get_volume(disk, "0")
    index.build_index(volume, disk, tmp_path / "remote.db", log=lambda *_: None)
    seen = range_server.handler.requests_seen
    fetched = sum(end - start + 1 for start, end in seen)
    assert fetched < 3 << 20, f"listing fetched {fetched} bytes of a {big.stat().st_size}-byte zip"
    idx = index.open_index(tmp_path / "remote.db")
    row = idx.lookup("/part33.bin")
    before = len(seen)
    data = _contents(volume, disk, row)
    assert data == zipfile.ZipFile(big).read("part33.bin")
    assert len(seen) - before <= 4   # one member: its local header and its bytes


def test_inner_sources(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    floppy = gzip.decompress((HERE.parent / "floppy-1440.img.gz").read_bytes())
    nested = tmp_path / "evidence.zip"
    with zipfile.ZipFile(nested, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("images/floppy.img", floppy)
    source = f"inner:{nested}#/images/floppy.img"
    cli.main(["info", source])
    out = capsys.readouterr().out
    assert "fat" in out and "/images/floppy.img in volume 0 of" in out and "deflate" in out
    cli.main(["cat", source, "/README.TXT"])
    readme = capsys.readouterr().out
    assert readme
    cli.main(["cat", f"inner:{nested}#0:/images/floppy.img", "/README.TXT"])
    assert capsys.readouterr().out == readme
    with pytest.raises(SystemExit, match="not found"):
        cli.main(["info", f"inner:{nested}#/images/missing.img"])
    with pytest.raises(SystemExit, match="must start with /"):
        cli.main(["info", f"inner:{nested}#images/floppy.img"])


def test_zip_inside_a_file_system(tmp_path, capsys, monkeypatch):
    # a FAT16 volume (no partition table) holding /loot.zip: tests/fixtures/fat16-zip.img.gz (make-fat-images.sh)
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    fixturecopy.gunzip("fat16-zip.img.gz", tmp_path / "fat.cdr")
    source = f"inner:{tmp_path / 'fat.cdr'}#/loot.zip"
    cli.main(["ls", source, "/docs"])
    assert "notes.txt" in capsys.readouterr().out
    cli.main(["cat", source, "/readme.txt"])
    assert capsys.readouterr().out == "hello archive\n"


def test_gui_browses_an_archive_and_an_inner_source(env, server, tmp_path):  # noqa: F811
    server.json("POST", "/api/disks", {"name": "case", "url": str(HERE / "solid.7z")}, expect=201)
    vol = server.json("GET", "/api/disks/case")["volumes"][0]
    assert vol["fs_type"] == "archive" and vol["description"].startswith("7z archive")
    job = server.json("POST", f"/api/disks/case/volumes/{vol['label']}/index", {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    names = {row["name"] for row in server.json("GET", vol_url("case", vol["label"], "ls", path="/docs"))}
    assert names == {"notes.txt", "ünïcödé ✓.txt"}
    entry = server.json("GET", vol_url("case", vol["label"], "entry", path="/docs/notes.txt"))
    details = dict(entry["archive"])
    assert details["compression"].startswith("LZMA2") and "solid" in details and "CRC-32" in details
    floppy = tmp_path / "floppy.zip"
    with zipfile.ZipFile(floppy, "w") as z:
        z.writestr("floppy.img", gzip.decompress((HERE.parent / "floppy-1440.img.gz").read_bytes()))
    server.json("POST", "/api/disks", {"name": "nested", "url": f"inner:{floppy}#/floppy.img"}, expect=201)
    vols = server.json("GET", "/api/disks/nested")["volumes"]
    assert vols[0]["fs_type"] == "fat"
    server.json("POST", "/api/disks", {"name": "bad", "url": f"inner:{floppy}#floppy.img"}, expect=400)


def _zip64(data: bytes, prefix: bytes = b"") -> bytes:
    """A one-member zip whose sizes, offset and counts are all in Zip64 records (as a zip over 4 GiB has them)."""
    name, crc = b"big/z.txt", zlib.crc32(data)
    local = struct.pack("<4sHHHHHIIIHH", b"PK\x03\x04", 45, 0, 0, 0, 0x21, crc, 0xFFFFFFFF, 0xFFFFFFFF, len(name), 20)
    local += name + struct.pack("<HHQQ", 1, 16, len(data), len(data)) + data
    cd_at = len(prefix) + len(local) - len(prefix)
    extra = struct.pack("<HHQQQ", 1, 24, len(data), len(data), 0)
    central = struct.pack("<4sHHHHHHIIIHHHHHII", b"PK\x01\x02", 0x031E, 45, 0, 0, 0, 0x21, crc, 0xFFFFFFFF, 0xFFFFFFFF,
                          len(name), len(extra), 0, 0, 0, 0o100644 << 16, 0xFFFFFFFF) + name + extra
    z64_at = cd_at + len(central)
    end64 = struct.pack("<4sQHHIIQQQQ", b"PK\x06\x06", 44, 45, 45, 0, 0, 1, 1, len(central), cd_at)
    locator = struct.pack("<4sIQI", b"PK\x06\x07", 0, z64_at, 1)
    end = struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0)
    return prefix + local + central + end64 + locator + end


def test_zip64_records():
    body = b"zip64 member\n" * 10
    fs = open_archive(io.BytesIO(_zip64(body)))
    assert fs.zip64 and "Zip64" in fs.summary()
    (member,) = fs.members()
    assert member.size == len(body) and _read(fs, member) == body
    # data in front (a self-extracting stub) moves every offset, the Zip64 record's too
    shifted = open_archive(io.BytesIO(_zip64(body, prefix=b"MZ" + bytes(510))))
    (member,) = shifted.members()
    assert shifted.shift == 512 and shifted.open(member).read() == body


def test_member_names_never_become_options(monkeypatch):
    from cdexp.archive import Member, external

    calls = []
    monkeypatch.setattr(external.subprocess, "run", lambda argv, **kw: calls.append(argv) or SystemExit)
    member = Member(stored="--options=x", kind="file", size=1, ref=1, info={"method": "test"})
    fs = open_archive(_open(HERE / "basic.zip", "rb"))
    with pytest.raises(ArchiveError):
        external.extract(fs, member)
    assert not any("--options=x" in argv for argv in calls)


def _tampered(tmp_path, name: str, edit) -> Path:
    data = bytearray((HERE / name).read_bytes())
    edit(data)
    out = tmp_path / f"tampered-{name}"
    out.write_bytes(bytes(data))
    return out


def test_check_archive_gives_each_members_time_and_its_basis(tmp_path, capsys, env):  # noqa: F811
    """The MCP server's round r1221 (the Hacking Case, the USB case): whether check-archive lists members, and when
    they were written, could not be told. With --all every member is listed with its recorded time; an MS-DOS time,
    the writer's local clock, comes without Z and says so, a UTC extra field's with Z."""
    import json
    import struct
    import zipfile

    out = tmp_path / "times.zip"
    with zipfile.ZipFile(out, "w") as z:
        z.writestr(zipfile.ZipInfo("dos.txt", date_time=(2004, 8, 26, 15, 5, 10)), b"local clock")
        utc = zipfile.ZipInfo("utc.txt", date_time=(2004, 8, 26, 15, 5, 10))
        utc.extra = struct.pack("<HHBi", 0x5455, 5, 1, 1093532710)           # 2004-08-26T15:05:10Z
        z.writestr(utc, b"utc")
    cli.main(["check-archive", "--json", str(out)])
    members = {m["path"]: m for m in json.loads(capsys.readouterr().out)["members"]}
    dos, stamped = members["/dos.txt"], members["/utc.txt"]
    assert dos["modified"].startswith("2004-08-26T15:05:10") and not dos["modified"].endswith("Z")
    assert dos["time_basis"].startswith("MS-DOS time: the writer's local clock")
    assert stamped["modified"].startswith("2004-08-26T15:05:10") and stamped["modified"].endswith("Z")
    assert stamped["time_basis"].startswith("UTC (the extended timestamp extra field")
    cli.main(["check-archive", "--all", str(out)])
    text = capsys.readouterr().out
    assert "[ok] /dos.txt (modified 2004-08-26T15:05:10" in text and "[ok] /utc.txt (modified" in text


def test_check_archive(tmp_path, capsys):
    for name in ("basic.zip", "solid.7z", "mszip.cab", "notes.txt.gz", "pax.tar.xz"):
        cli.main(["check-archive", str(HERE / name)])
        out = capsys.readouterr().out
        assert " 0 bad, 0 warning" in out, (name, out)
    for name in ("libarchive/rar5_win32.rar", "libarchive/cab_3.cab", "libarchive/rar_compress_best.rar",
                 "libarchive/rar5_solid.rar"):
        cli.main(["check-archive", str(HERE / name)])
        assert " 0 bad" in capsys.readouterr().out

    def flip_notes(d):
        d[d.find(b"docs/notes.txt") + 54] ^= 0x55

    def rename_local(d):
        i = d.find(b"readme.txt")
        d[i:i + 10] = b"README.TXT"

    for name, edit, expect in (("basic.zip", flip_notes, "[bad] /docs/notes.txt"),
                               ("copy.7z", lambda d: d.__setitem__(2000, d[2000] ^ 1), "the CRC-32 does not match"),
                               ("stored.cab", lambda d: d.__setitem__(5000, d[5000] ^ 1), "fail their checksum"),
                               ("pax.tar.gz", lambda d: d.__setitem__(3000, d[3000] ^ 1), "[bad] (gzip stream)")):
        with pytest.raises(SystemExit, match="failed their check"):
            cli.main(["check-archive", str(_tampered(tmp_path, name, edit))])
        assert expect in capsys.readouterr().out, name
    cli.main(["check-archive", "--json", str(_tampered(tmp_path, "basic.zip", rename_local))])
    report = json.loads(capsys.readouterr().out)
    (row,) = [m for m in report["members"] if m["status"] == "warning"]
    assert row["path"] == "/readme.txt" and "name 'README.TXT'" in row["detail"]
    floppy = tmp_path / "floppy.img"
    fixturecopy.unpack(HERE.parent / "floppy-1440.img.gz", floppy)
    with pytest.raises(SystemExit, match="archives only"):
        cli.main(["check-archive", str(floppy)])


def test_gui_check_archive(env, server):  # noqa: F811
    server.json("POST", "/api/disks", {"name": "arc", "url": str(HERE / "basic.zip")}, expect=201)
    job = server.json("POST", "/api/disks/arc/volumes/0/index", {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    job = server.json("POST", "/api/disks/arc/volumes/0/analysis/check-archive", {}, expect=202)["job"]
    done = server.wait_job(job["id"])
    assert done["status"] == "done" and done["message"].startswith("6 row(s)")


def test_self_extracting_archives(tmp_path, capsys):
    for name, kind, at in (("7zip_sfx_modified_pe.exe", "7z", 4629), ("rar_sfx.exe", "RAR", 98816)):
        path = HERE / "libarchive" / name
        disk = LocalDisk(str(path))
        (vol,) = [v for v in volumes(disk) if v.fs_type == "archive"]
        assert vol.offset == at and f"self-extracting: {at} bytes of program before it" in vol.description
        cli.main(["info", str(path)])
        assert f"{kind} archive, self-extracting ({at} bytes" in capsys.readouterr().out
    # a program that carries a bare RAR signature (as SFX modules do) before the real archive: not taken for it
    seven = (HERE / "solid.7z").read_bytes()
    decoy = tmp_path / "setup.exe"
    decoy.write_bytes(b"MZ" + bytes(100) + b"Rar!\x1a\x07\x00" + bytes(300) + seven)
    fs = open_archive(_open(decoy, "rb"))
    assert fs.kind == "7z" and {m.path for m in fs.entries()} == set(MANIFEST["solid.7z"])
    # a program with no archive in it is not an archive
    plain = tmp_path / "plain.exe"
    plain.write_bytes(b"MZ" + bytes(5000) + b"7z\xbc\xaf\x27\x1c" + bytes(100))
    with open(plain, "rb") as program:
        assert recognize(program) is None
    assert not any(v.fs_type for v in volumes(LocalDisk(str(plain))))


def test_zstandard(capsys, monkeypatch):
    concat = open_archive(_open(HERE / "concat.tar.zst", "rb"))
    concat.entries()
    assert concat.summary() == "tar archive (zstd-compressed)" and concat.fh.members == 2
    cli.main(["check-archive", str(HERE / "pax.tar.zst")])
    assert " 0 bad" in capsys.readouterr().out
    # without the zstandard package (and before Python 3.14), a clear reason
    import builtins

    real_import = builtins.__import__

    def no_zstd(name, *args, **kwargs):
        if name in ("zstandard", "compression"):
            raise ImportError(name)
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", no_zstd)
    with pytest.raises(ArchiveError, match="zstandard package"):
        open_archive(_open(HERE / "notes.txt.zst", "rb")).entries()


class _Folder(http.server.BaseHTTPRequestHandler):
    """Serves every file of a folder with Range support; the query string is ignored (as a SAS would be checked)."""
    root: Path = None

    def log_message(self, *args):
        pass

    def _path(self):
        return self.root / self.path.split("?", 1)[0].lstrip("/")

    def do_HEAD(self):
        p = self._path()
        if not p.is_file():
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(p.stat().st_size))
        self.send_header("ETag", f'"{p.stat().st_mtime_ns}"')
        self.end_headers()

    def do_GET(self):
        p = self._path()
        m = re.match(r"bytes=(\d+)-(\d+)", self.headers.get("Range", ""))
        data = p.read_bytes()[int(m[1]):int(m[2]) + 1]
        self.send_response(206)
        self.send_header("Content-Range", f"bytes {m[1]}-{m[2]}/*")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def _contents_of(source: str, path: str, tmp_path: Path) -> bytes:
    disk = cli.open_any(source)
    volume = get_volume(disk, "auto")
    db = tmp_path / f"{hashlib.sha256(source.encode()).hexdigest()[:8]}.db"
    index.build_index(volume, disk, db, log=lambda *_: None)
    return _contents(volume, disk, index.open_index(db).lookup(path))


def test_split_sets(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    split = HERE / "split"
    big = MANIFEST["split/set.zip"]["/big.bin"]["sha256"]
    # found from any first part, or given as parts:
    for source in (str(split / "set.7z.001"), str(split / "set.zip"), str(split / "set.z01"),
                   "parts:" + "+".join(str(split / f"set.7z.00{n}") for n in range(1, 5))):
        assert hashlib.sha256(_contents_of(source, "/big.bin", tmp_path)).hexdigest() == big, source
    fs = get_volume(cli.open_any(str(split / "set.zip")), "0").fs
    assert fs.summary() == "zip archive, split into 4 parts"
    # the last part of a split zip alone: what it holds is read, the rest is listed with the reason
    alone = tmp_path / "alone"
    alone.mkdir()
    shutil.copy(split / "set.zip", alone / "set.zip")
    fs = open_archive(_open(alone / "set.zip", "rb"))
    by_path = {m.path: m for m in fs.entries()}
    assert "only the members stored in it" in fs.problems[0]
    assert "which is not here" in by_path["/big.bin"].info["split"]
    assert fs.open(by_path["/readme.txt"]).read() == b"hello archive\n"
    # RAR volumes, old naming (X.rar, X.r00, ...): found from X.rar
    sets = HERE / "libarchive" / "volumes"
    old = tmp_path / "old"
    old.mkdir()
    for n in range(4):
        shutil.copy(sets / f"rar_multivolume.part000{n + 1}.rar", old / ("evidence.rar" if n == 0 else f"evidence.r{n - 1:02d}"))
    fs = get_volume(cli.open_any(str(old / "evidence.rar")), "0").fs
    assert fs.summary() == "RAR 4 archive (4 volumes)"
    # a raw disk image in three .001 parts
    floppy = gzip.decompress((HERE.parent / "floppy-1440.img.gz").read_bytes())
    third = len(floppy) // 3
    for n, piece in enumerate((floppy[:third], floppy[third:2 * third], floppy[2 * third:]), 1):
        (tmp_path / f"floppy.img.00{n}").write_bytes(piece)
    disk = cli.open_any(str(tmp_path / "floppy.img.001"))
    assert disk.size == len(floppy) and "split into 3 parts" in disk.describe()
    assert get_volume(disk, "0").fs_type == "fat"


@pytest.mark.parametrize("first", ["rar5_multiarchive_solid.part01.rar", "rar_multivolume.part0001.rar",
                                   "rar_multivolume_uncompressed_files.part01.rar"])
def test_rar_volume_sets(first, monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    want = json.loads((HERE / "libarchive" / "volumes" / "volumes.json").read_text(encoding="utf-8"))[first]
    disk = cli.open_any(str(HERE / "libarchive" / "volumes" / first))
    assert len(disk.disks) == want["parts"]
    fs = get_volume(disk, "0").fs
    assert fs.summary() == want["summary"]
    got = {m.path: m for m in fs.entries()}
    assert set(got) == set(want["entries"])
    for path, expect in want["entries"].items():
        if "sha256" not in expect:
            continue
        member = got[path]
        assert len(member.info["_segments"]) == expect["pieces"]
        data = _read(fs, member)
        assert hashlib.sha256(data).hexdigest() == expect["sha256"] and zlib.crc32(data) == member.info["crc32"], path


def test_split_set_over_http(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    handler = type("H", (_Folder,), {"root": HERE / "split"})
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/set.7z.001?sv=test&sig=SECRET"
        data = _contents_of(url, "/big.bin", tmp_path)
        assert hashlib.sha256(data).hexdigest() == MANIFEST["split/set.7z.001"]["/big.bin"]["sha256"]
    finally:
        server.shutdown()
        server.server_close()


def test_gui_split_sets(env, server):  # noqa: F811
    split = HERE / "split"
    server.json("POST", "/api/disks", {"name": "first", "url": str(split / "set.7z.001")}, expect=201)
    server.json("POST", "/api/disks", {"name": "listed",
                                       "url": "parts:" + "+".join(str(split / f"set.7z.00{n}") for n in range(1, 5))},
                expect=201)
    for name in ("first", "listed"):
        info = server.json("GET", f"/api/disks/{name}")
        assert "split into 4 parts" in info["image"] and info["volumes"][0]["fs_type"] == "archive"
    server.json("POST", "/api/disks", {"name": "bad", "url": "parts:only-one"}, expect=400)


def _encrypted_zips(tmp_path) -> dict:
    """zip archives encrypted with the password 'infected': ZipCrypto (Info-ZIP) and WinZip AES (7-Zip); and an AE-2
    copy (no CRC-32: the HMAC is the check), made by editing the AE-1 one."""
    # 7-Zip's program is 7zz on macOS and Linux, 7z on Windows (7-Zip or NanaZip); Info-ZIP's zip is not on Windows,
    # where 7-Zip makes the ZipCrypto archive too (-mem=ZipCrypto)
    seven = shutil.which("7zz") or shutil.which("7z")
    if not seven:
        pytest.skip("needs 7-Zip (7zz or 7z) to make encrypted zips")
    src = tmp_path / "src"
    src.mkdir()
    (src / "readme.txt").write_bytes(b"hello archive\n")
    (src / "notes.txt").write_bytes(b"".join(b"line %04d\n" % i for i in range(3000)))
    out = {}
    if shutil.which("zip"):
        subprocess.run(["zip", "-q", "-P", "infected", str(tmp_path / "zipcrypto.zip"), "readme.txt", "notes.txt"],
                       cwd=src, check=True)
    else:
        subprocess.run([seven, "a", "-bso0", "-tzip", "-mem=ZipCrypto", "-pinfected", str(tmp_path / "zipcrypto.zip"),
                        "readme.txt", "notes.txt"], cwd=src, check=True, capture_output=True)
    subprocess.run([seven, "a", "-bso0", "-tzip", "-mem=AES256", "-pinfected", str(tmp_path / "aes.zip"),
                    "readme.txt", "notes.txt"], cwd=src, check=True, capture_output=True)
    data = bytearray((tmp_path / "aes.zip").read_bytes())
    at = 0
    while (at := data.find(b"\x01\x99\x07\x00\x01\x00AE", at)) >= 0:   # AE-1 -> AE-2: version 2, CRC-32 zeroed
        data[at + 4] = 2
        at += 1
    for signature, crc_at in ((b"PK\x03\x04", 14), (b"PK\x01\x02", 16)):
        at = 0
        while (at := data.find(signature, at)) >= 0:
            data[at + crc_at:at + crc_at + 4] = bytes(4)
            at += 4
    (tmp_path / "ae2.zip").write_bytes(bytes(data))
    for name in ("zipcrypto.zip", "aes.zip", "ae2.zip"):
        out[name] = tmp_path / name
    return out


def test_decryption(tmp_path):
    notes = b"".join(b"line %04d\n" % i for i in range(3000))
    for name, path in _encrypted_zips(tmp_path).items():
        with pytest.raises(ArchiveError, match="unlock the volume with its password"):
            fs = open_archive(_open(path, "rb"))
            fs.open(fs.lookup("/notes.txt"))
        with pytest.raises(ArchiveError, match="wrong password"):
            fs = open_archive(_open(path, "rb"), password="wrong")
            fs.open(fs.lookup("/notes.txt")).read()
        fs = open_archive(_open(path, "rb"), password="infected")
        assert fs.open(fs.lookup("/notes.txt")).read() == notes, name
        rows = {r["path"]: r for r in check(fs)}
        assert rows["/notes.txt"]["status"] == "ok", (name, rows)
        if name == "ae2.zip":
            assert "authentication code matches" in rows["/notes.txt"]["detail"]
    for name in ("encrypted.7z", "encrypted-names.7z"):
        fs = open_archive(_open(HERE / name, "rb"), password="infected")
        assert fs.open(fs.lookup("/readme.txt")).read() == b"hello archive\n"
    with pytest.raises(ArchiveError, match="wrong password"):
        open_archive(_open(HERE / "encrypted-names.7z", "rb"), password="wrong")


def test_unlock_archive_cli_and_gui(tmp_path, monkeypatch, capsys, env, server):  # noqa: F811
    pw = tmp_path / "pw.txt"
    pw.write_text("infected\n", encoding="utf-8")
    cli.main(["add", "sealed", str(HERE / "encrypted-names.7z")])
    with pytest.raises(SystemExit):
        cli.main(["ls", "sealed", "/"])
    monkeypatch.setattr("sys.stdin", io.StringIO("wrong\n"))
    with pytest.raises(SystemExit, match="does not unlock"):
        cli.main(["unlock", "sealed", "-v", "0", "--password-stdin"])
    cli.main(["unlock", "sealed", "-v", "0", "--password-file", str(pw)])
    cli.main(["cat", "sealed", "/readme.txt"])
    assert capsys.readouterr().out == "hello archive\n"
    # the GUI: locked until the password is given in the Unlock dialog
    server.json("POST", "/api/disks", {"name": "gui-sealed", "url": str(HERE / "encrypted-names.7z")}, expect=201)
    vol = server.json("GET", "/api/disks/gui-sealed")["volumes"][0]
    assert vol["encryption"] == "archive" and vol["locked"]
    server.json("POST", "/api/disks/gui-sealed/volumes/0/unlock", {"password": "wrong"}, expect=422)
    server.json("POST", "/api/disks/gui-sealed/volumes/0/unlock", {"password": "infected"}, expect=200)
    vol = server.json("GET", "/api/disks/gui-sealed")["volumes"][0]
    assert not vol["locked"] and vol["fs_type"] == "archive"
    # encrypted members, readable listing: browsable, flagged, a password unlocks the members
    server.json("POST", "/api/disks", {"name": "gui-members", "url": str(HERE / "encrypted.7z")}, expect=201)
    vol = server.json("GET", "/api/disks/gui-members")["volumes"][0]
    assert vol["encryption"] == "archive" and not vol["locked"] and "1 encrypted member" in vol["description"]


ENCRYPTED_RAR = ["rar4_encrypted.rar", "rar4_encrypted_filenames.rar", "rar4_solid_encrypted.rar",
                 "rar4_solid_encrypted_filenames.rar", "rar5_encrypted.rar", "rar5_encrypted_filenames.rar",
                 "rar5_solid_encrypted.rar", "rar5_solid_encrypted_filenames.rar"]


@pytest.mark.parametrize("name", ENCRYPTED_RAR)
def test_rar_decryption(name):
    path = HERE / "libarchive" / name
    with open(path, "rb") as fh:
        if "filenames" in name:
            with pytest.raises(ArchiveError, match="headers are encrypted"):
                open_archive(fh)
            with pytest.raises(ArchiveError, match="wrong password"):
                open_archive(fh, password="nope")
    fs = open_archive(_open(path, "rb"), password=["password", "password2"])
    got = {m.path: m for m in fs.entries()}
    assert set(got) == {"/a.txt", "/b.txt", "/c.txt", "/d.txt"}
    # in any order: a solid archive's later members are decoded through the earlier ones
    for path_, member in sorted(got.items(), reverse=True):
        letter = path_[1]
        assert _read(fs, member) == f"This is from {letter}.txt".encode(), (name, path_)
    rows = {r["path"]: r["status"] for r in check(fs)}
    assert set(rows.values()) == {"ok"}, rows


def test_rar_unlock_with_two_passwords(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    pw = tmp_path / "pw.txt"
    pw.write_text("password\npassword2\n", encoding="utf-8")
    source = str(HERE / "libarchive" / "rar5_encrypted.rar")
    cli.main(["unlock", source, "-v", "0", "--password-file", str(pw)])
    for letter in "bd":
        cli.main(["cat", source, f"/{letter}.txt"])
        assert capsys.readouterr().out == f"This is from {letter}.txt"


def test_rar_unlock_with_two_passwords_over_the_api(env, server):  # noqa: F811
    """The API's `passwords`, as --password-file with one per line: members with different passwords open."""
    from test_gui import vol_url

    server.json("POST", "/api/disks", {"name": "two-pw", "url": str(HERE / "libarchive" / "rar5_encrypted.rar")},
                expect=201)
    body = {"passwords": ["password"]}
    server.json("POST", vol_url("two-pw", "0", "unlock"), body, expect=200)        # one: unlocks, b.txt only
    server.json("POST", vol_url("two-pw", "0", "unlock"), {"passwords": ["password", "password2"]}, expect=200)
    job = server.json("POST", vol_url("two-pw", "0", "index"), {"rebuild": True}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    for letter in "bd":
        response, raw = server.request("GET", vol_url("two-pw", "0", "download", path=f"/{letter}.txt"))
        assert response.status == 200 and raw == f"This is from {letter}.txt".encode()
    for bad in ({"passwords": []}, {"passwords": ["x"] * 17}, {"passwords": ["ok", ""]},
                {"passwords": ["a"], "password": "b"}, {"passwords": "password"}):
        server.json("POST", vol_url("two-pw", "0", "unlock"), bad, expect=400)


def test_cabinet_sets(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    lib = HERE / "libarchive"
    # found from the first cabinet by the names its header records
    for part in ("p1", "p2"):
        shutil.copy(lib / f"cab_multi.{part}.cab", tmp_path / f"test_read_format_cab_multi.{part}.cab")
    for source in (str(tmp_path / "test_read_format_cab_multi.p1.cab"),
                   f"parts:{lib / 'cab_multi.p1.cab'}+{lib / 'cab_multi.p2.cab'}"):
        fs = get_volume(cli.open_any(source), "0").fs
        assert fs.summary() == "cabinet (version 1.3; none), a set of 2 cabinets"
        (member,) = fs.entries()
        assert member.path == "/ones" and _read(fs, member) == b"\x01" * 512
        assert fs.verify(member) == (True, "1 data block checksum(s) match")
    # the first cabinet alone: listed, the reason given
    fs = open_archive(_open(lib / "cab_multi.p1.cab", "rb"))
    assert fs.entries()[0].info["split"] == "continues into a cabinet that is not here"


@pytest.mark.parametrize(("name", "page"), [("データ2.cab", "cp932"), ("données2.cab", "cp1252"), ("данные2.cab", "utf-8")])
def test_the_next_cabinet_of_a_set_is_found_by_a_name_that_is_not_ascii(name, page):
    from cdexp import parts

    head = b"MSCF" + bytes(26) + struct.pack("<HHH", 2, 1, 0) + name.encode(page) + b"\0disk 2\0"
    assert parts._cab_next(head) == (False, name)


def _inside(tmp_path, files: dict[str, bytes]) -> str:
    """A zip of these files in a folder, stored: the source around them."""
    import zipfile

    path = tmp_path / "case.zip"
    with zipfile.ZipFile(path, "w") as z:
        for name, data in files.items():
            z.writestr(f"share/{name}", data)
    return str(path)


@pytest.mark.parametrize("first", ("set.7z.001", "set.zip", "set.z01"))
def test_a_split_set_inside_another_source_is_read_as_one(tmp_path, monkeypatch, first):
    """The MCP server's session, 2026-12-28: only the first part was opened, with the others beside it."""
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    folder = HERE / "split"
    parts = sorted(p for p in folder.iterdir() if (".7z." in p.name) == (".7z." in first))
    disk = cli.open_any(f"inner:{_inside(tmp_path, {p.name: p.read_bytes() for p in parts})}#/share/{first}")
    fs, alone = get_volume(disk, "0").fs, get_volume(cli.open_any(str(folder / first)), "0").fs
    got = {m.path: _read(fs, m) for m in fs.entries() if m.kind == "file"}
    assert got and got == {m.path: _read(alone, m) for m in alone.entries() if m.kind == "file"}
    assert disk.describe().startswith("split into 4 parts (set.") and "/share/set." in disk.describe() and "case.zip" in disk.describe()
    assert not getattr(disk, "cdexp_incomplete", None)
    disk.close()


def test_a_cabinet_set_inside_another_source(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    held = {f"test_read_format_cab_multi.{p}.cab": (HERE / "libarchive" / f"cab_multi.{p}.cab").read_bytes() for p in ("p1", "p2")}
    with contextlib.closing(cli.open_any(f"inner:{_inside(tmp_path, held)}#/share/test_read_format_cab_multi.p1.cab")) as disk:
        fs = get_volume(disk, "0").fs
        assert fs.summary().endswith("a set of 2 cabinets") and _read(fs, fs.entries()[0]) == b"\x01" * 512


def test_a_set_inside_another_source_that_lacks_a_part_says_so(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    held = {p.name: p.read_bytes() for p in (HERE / "split").glob("set.7z.*") if not p.name.endswith("3")}
    with contextlib.closing(cli.open_any(f"inner:{_inside(tmp_path, held)}#/share/set.7z.001")) as disk:
        assert disk.cdexp_incomplete.startswith("INCOMPLETE: part set.7z.003 is missing and set.7z.004 is here")
    assert "INCOMPLETE: part set.7z.003" in capsys.readouterr().err


def test_a_name_inside_another_source_is_never_looked_up_on_this_computer(monkeypatch, tmp_path):
    """The commit security review: on Windows a member named as a share's path had this computer ask that host."""
    from cdexp import parts
    from cdexp.inner import Folder

    monkeypatch.setattr(parts.os, "stat", lambda path, *a, **k: pytest.fail(f"asked for {path}"))
    monkeypatch.setattr(parts.os.path, "isfile", lambda path: pytest.fail(f"asked for {path}"))
    names = [rf"/\\host\share\x.00{n}" for n in (1, 2)]
    held = [SimpleNamespace(size=5, cache_path=None) for _ in names]
    parts.ConcatDisk(held, names, inside=True)
    joined = parts.ConcatDisk(held, names, cache_root=tmp_path, inside=True)
    assert joined.cache_path.parent == tmp_path
    rows = [{"kind": "file", "name": n[1:], "id": i} for i, n in enumerate(names)]
    look = Folder(SimpleNamespace(index=SimpleNamespace(children=lambda *a, **k: rows), case_insensitive=False))
    assert parts.discover(names[0], look=look) == names and look.name(names[0]) == names[0][1:]
    # a cabinet names the next one, which is a file name whatever it looks like
    assert look.sibling("/a/b.cab", "c.cab") == "/a/c.cab"


def test_what_is_beside_a_part_is_listed_once_and_without_deleted_files():
    """What a deleted part's place holds can be another file's; and a set can claim thousands of parts."""
    from cdexp.inner import Folder

    asked = []

    class Index:
        def children(self, path, include_deleted=True):
            asked.append((path, include_deleted))
            return [{"kind": "file", "name": "X2.SWM", "id": 2}, {"kind": "dir", "name": "x3.swm", "id": 3}]
    look = Folder(SimpleNamespace(index=Index(), case_insensitive=True))
    assert look.exists("/a/x2.swm") and not look.exists("/a/x3.swm") and not any(look.exists(f"/a/x{n}.swm") for n in range(4, 2000))
    assert asked == [("/a", False)]
    look.session.case_insensitive, look.folder = False, None
    assert not look.exists("/a/x2.swm") and look.exists("/a/X2.SWM")


def test_lzx_frames_continue_the_bitstream():
    from cdexp.archive.cab import _Bits

    # a frame whose data ends on an odd word boundary: the reader loads a filler word past its end, which must
    # not be taken for the next frame's first bits
    bits = _Bits()
    bits.feed(b"\xff\xff")          # one word of real data
    assert bits.read(16) == 0xFFFF
    bits.ensure(1)                  # what a Huffman lookup does near the end: loads a filler word (zeros)
    bits.align_frame()
    bits.feed(b"\x34\x12")          # the next frame
    assert bits.read(16) == 0x1234


@pytest.mark.skipif(not __import__("os").environ.get("CDEXP_NETWORK_TESTS"),
                    reason="reads Microsoft's 643 MB wsusscn2.cab over HTTPS (about 20 MB); set CDEXP_NETWORK_TESTS=1")
def test_real_lzx_cabinet_over_https(tmp_path, monkeypatch):
    """A real LZX:21 cabinet: its first member, and a cabinet inside it whose own block checksums (12,513 members)
    check the LZX output of both layers."""
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    url = "https://catalog.s.download.windowsupdate.com/microsoftupdate/v6/wsusscan/wsusscn2.cab"
    fs = get_volume(cli.open_any(url), "0").fs
    assert fs.summary().startswith("cabinet (version 1.3; LZX:21)")
    assert fs.open(fs.lookup("/index.xml")).read().lstrip(b"\xef\xbb\xbf").startswith(b"<INDEX")
    inner = get_volume(cli.open_any(f"inner:{url}#/package2.cab"), "0").fs
    statuses = {r["status"] for r in check(inner)}
    assert statuses == {"ok"}


def test_gui_unlocks_a_rar_with_encrypted_headers(env, server):  # noqa: F811
    server.json("POST", "/api/disks", {"name": "rarh", "url": str(HERE / "libarchive" / "rar5_encrypted_filenames.rar")},
                expect=201)
    vol = server.json("GET", "/api/disks/rarh")["volumes"][0]
    assert vol["encryption"] == "archive" and vol["locked"]
    server.json("POST", "/api/disks/rarh/volumes/0/unlock", {"password": "wrong"}, expect=422)
    server.json("POST", "/api/disks/rarh/volumes/0/unlock", {"password": "password"}, expect=200)
    job = server.json("POST", "/api/disks/rarh/volumes/0/index", {}, expect=202)["job"]
    done = server.wait_job(job["id"])
    assert done["status"] == "done", done.get("message")
    names = {row["name"] for row in server.json("GET", vol_url("rarh", "0", "ls", path="/"))}
    assert names == {"a.txt", "b.txt", "c.txt", "d.txt"}


def test_rar_without_external_tools(monkeypatch):
    """RAR compression is decoded here (rardec.py): with no bsdtar or 7-Zip on PATH, PPMd, the RarVM E8 filter,
    the RAR 5 ARM filter and solid archives read in any order all come out matching their CRC-32s."""
    monkeypatch.setenv("PATH", "/nonexistent")
    for name in ("rar_compress_best.rar", "rar_filter.rar", "rar5_arm.rar", "rar5_solid.rar", "rar4_solid_encrypted.rar"):
        fs = open_archive(_open(HERE / "libarchive" / name, "rb"), password="password")
        files = [m for m in fs.entries() if m.kind == "file"]
        for member in reversed(files):   # the last member of a solid archive first: decoded through the others
            data = _read(fs, member)
            assert len(data) == member.size and zlib.crc32(data) == member.info["crc32"], (name, member.path)


def test_rar_damage_is_reported():
    data = bytearray((HERE / "libarchive" / "rar_compress_best.rar").read_bytes())
    data[3000] ^= 0x40   # inside the PPMd data of the first member
    fs = open_archive(io.BytesIO(bytes(data)))
    member = next(m for m in fs.entries() if m.path == "/LibarchiveAddingTest.html")
    with pytest.raises(ArchiveError, match="cannot decompress|CRC-32"):
        _read(fs, member)


def test_ppmd_model_restarts():
    """PPMd var.H with a 1 MiB model over 200 KB of text: the model fills and restarts 3 times, and the
    sub-allocator's glue pass runs 28 times; RAR's own test archives are too small to reach those paths.
    ppmd-h-restarts.bin was made by a benchmark encoder driving rardec's model (RAR's carryless range coder),
    and the decoder of commit 92b5923, checked against real RAR archives, decodes it to the same text."""
    from cdexp.archive.rardec import Ppmd7

    class Feed:
        def __init__(self, data):
            self.data, self.i = data + bytes(8), 0

        def byte(self):
            self.i += 1
            return self.data[self.i - 1]

    model = Ppmd7(1 << 20, 6, 0)
    model.init_range(Feed((HERE / "ppmd-h-restarts.bin").read_bytes()))
    out = bytes(model.decode_symbol() for _ in range(200000))
    assert hashlib.sha256(out).hexdigest() == "b793ff9c725506e19a9d7c340b24c4a38370e7557cbe85c8257582fd27375285"


SECUREZIP = HERE / "securezip"


@pytest.mark.parametrize("name, cipher", [("lorem-secure.zip", "AES-256"), ("lorem-secure-aes128.zip", "AES-128"),
                                          ("lorem-secure-aes192.zip", "AES-192"), ("lorem-secure-store.zip", "AES-256"),
                                          ("lorem-secure-full.zip", "AES-256"), ("lorem-secure-full-small.zip", "AES-256")])
def test_pkware_strong_encryption(name, cipher):
    """SecureZIP's AES strong encryption, member data and (-full) the central directory, with the password."""
    fs = open_archive(_open(SECUREZIP / name, "rb"), password=["wrong", "lorem.txt"])
    (member,) = [m for m in fs.entries() if m.kind == "file"]
    data = _read(fs, member)
    assert data.startswith(b"Lorem ipsum") and zlib.crc32(data) == member.info["crc32"]
    assert member.info["encrypted"] == f"PKWARE strong encryption ({cipher})"
    assert {r["status"] for r in check(fs)} == {"ok"}
    if "full" in name:
        assert "file list encrypted (PKWARE strong encryption, AES-256; decrypted" in fs.summary()
        with pytest.raises(ArchiveError, match="file list is encrypted"):
            open_archive(_open(SECUREZIP / name, "rb")).entries()
        with pytest.raises(ArchiveError, match="wrong password"):
            open_archive(_open(SECUREZIP / name, "rb"), password="nope").entries()
    else:
        fs = open_archive(_open(SECUREZIP / name, "rb"), password="nope")
        with pytest.raises(ArchiveError, match="wrong password"):
            fs.open([m for m in fs.entries() if m.kind == "file"][0]).read()


def test_pkware_strong_encryption_mixed_and_deflate64():
    fs = open_archive(_open(SECUREZIP / "lorem-secure-mixed.zip", "rb"), password="lorem.txt")
    got = {m.path: m for m in fs.entries()}
    assert got["/strong.txt"].info["encrypted"] == "PKWARE strong encryption (AES-256)"
    for path in ("/plain.txt", "/strong.txt", "/traditional.txt"):
        data = fs.open(got[path]).read()
        assert data.startswith(path[1:].encode() + b" - Lorem") and zlib.crc32(data) == got[path].info["crc32"]
    fs = open_archive(_open(SECUREZIP / "lorem-secure-deflate64.zip", "rb"), password="lorem.txt")
    with pytest.raises(ArchiveError, match="Deflate64 under encryption"):
        fs.open(fs.lookup("/lorem.txt")).read()


def test_gui_unlocks_an_encrypted_zip_file_list(env, server):  # noqa: F811
    server.json("POST", "/api/disks", {"name": "ses", "url": str(SECUREZIP / "lorem-secure-full.zip")}, expect=201)
    vol = server.json("GET", "/api/disks/ses")["volumes"][0]
    assert vol["encryption"] == "archive" and vol["locked"]
    server.json("POST", "/api/disks/ses/volumes/0/unlock", {"password": "wrong"}, expect=422)
    server.json("POST", "/api/disks/ses/volumes/0/unlock", {"password": "lorem.txt"}, expect=200)


def test_quantum_cabinets():
    """Quantum: libmspack's test cabinet decodes to the text (and MD5) its tests expect; crafted ones fail cleanly."""
    lib = HERE / "libmspack"
    fs = open_archive(_open(lib / "mszip_lzx_qtm.cab", "rb"))
    assert fs.summary() == "cabinet (version 1.3; LZX:18, MSZIP, Quantum)"
    member = fs.lookup("/qtm.txt")
    assert member.info["method"] == "Quantum (window 2^18)" and "checked on one small sample" in member.info["caution"]
    data = _read(fs, member)
    assert data == b"If you can read this, the Quantum decompressor is working!\n"
    assert hashlib.md5(data).hexdigest() == "98fcfa4962a0f169a3c7fdbcb445cf17"
    for name in ("qtm-max-size-block.cab", "cve-2010-2801-qtm-flush.cab", "cve-2014-9556-qtm-infinite-loop.cab"):
        fs = open_archive(_open(lib / name, "rb"))
        for m in fs.entries():
            if m.kind == "file":
                try:
                    fs.open(m).read()
                except ArchiveError:
                    pass


@pytest.fixture
def small_gzip_index(monkeypatch, tmp_path):
    """Use the indexed gzip stream for the small fixtures too, with the cache in tmp_path."""
    pytest.importorskip("indexed_gzip")
    from cdexp.archive import stream

    monkeypatch.setattr(stream, "GZIP_INDEX_MIN", 0)
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    return tmp_path / "cache"


def test_gzip_index_is_saved_and_reused(small_gzip_index, tmp_path):
    from cdexp.archive.stream import IndexedGzip

    path = tmp_path / "copy.tar.gz"
    path.write_bytes((HERE / "pax.tar.gz").read_bytes())
    want = {}
    fs = open_archive(_open(path, "rb"))
    assert isinstance(fs.fh, IndexedGzip) and not fs.fh.reused
    for m in fs.entries():
        if m.kind == "file":
            want[m.path] = fs.open(m).read()
    assert list(small_gzip_index.rglob("gzip-index-*.idx")), "no index saved after the listing"
    again = open_archive(_open(path, "rb"))
    assert again.fh.reused
    assert {m.path: again.open(m).read() for m in again.entries() if m.kind == "file"} == want
    # the same contents as the ordinary decompressor gives
    plain = open_archive(io.BytesIO(path.read_bytes()))
    assert {m.path: plain.open(m).read() for m in plain.entries() if m.kind == "file"} == want


def test_gzip_index_concatenated_and_damaged(small_gzip_index, tmp_path):
    fs = open_archive(_open(HERE / "concat.tar.gz", "rb"))
    assert fs.fh.members == 2
    bad = bytearray((HERE / "pax.tar.gz").read_bytes())
    bad[len(bad) // 2] ^= 0xFF
    path = tmp_path / "bad.tar.gz"
    path.write_bytes(bytes(bad))
    with pytest.raises(ArchiveError):
        damaged = open_archive(_open(path, "rb"))
        for m in damaged.entries():
            damaged.open(m).read()


def test_gzip_index_over_http(small_gzip_index, range_server, monkeypatch):
    url = range_server(HERE / "pax.tar.gz")
    first = get_volume(cli.open_any(url), "0").fs
    names = {m.path: first.open(m).read() for m in first.entries() if m.kind == "file"}
    assert list(small_gzip_index.rglob("gzip-index-*.idx")), "the index is kept in the remote disk's cache"
    again = get_volume(cli.open_any(url), "0").fs
    assert again.fh.reused and {m.path: again.open(m).read() for m in again.entries() if m.kind == "file"} == names


def test_inner_names_a_file_with_a_hash_in_its_name():
    """inner: split at its last "#", so a file named with "#" (NIST CFReDS's cfreds_2015_data_leakage_rm#2.dd, in a
    7z) could not be named; it splits at the last "#" that a path follows, as every source that worked still does."""
    from cdexp import cli
    from cdexp.inner import split

    assert split("inner:case.7z#0:/cfreds_2015_data_leakage_rm#2.dd") == ("case.7z", "0", "/cfreds_2015_data_leakage_rm#2.dd")
    assert split("inner:case.7z#/dir/a#b/c#2.dd") == ("case.7z", "auto", "/dir/a#b/c#2.dd")
    assert split("inner:/cases/#1/evidence.zip#/disk.vhd") == ("/cases/#1/evidence.zip", "auto", "/disk.vhd")
    assert split("inner:evidence.zip#1:/disk.vhd") == ("evidence.zip", "1", "/disk.vhd")
    assert cli._describe("inner:https://h/a.7z#0:/x#2.dd") == "inner:https://h/a.7z#0:/x#2.dd"
    with pytest.raises(ValueError, match="must start with /"):
        split("inner:a.zip#disk.vhd")


def test_gui_opens_an_image_inside_a_saved_disk_without_saving_it(env, server, tmp_path):  # noqa: F811
    """POST .../open-inner: a disk image on a saved disk's volume, browsable through the usual routes under the name it
    returns, never written to sources.json, and forgotten with DELETE."""
    evidence = tmp_path / "evidence.zip"
    with zipfile.ZipFile(evidence, "w") as z:
        z.writestr("images/floppy.img", gzip.decompress((HERE.parent / "floppy-1440.img.gz").read_bytes()))
    server.json("POST", "/api/disks", {"name": "case", "url": str(evidence)}, expect=201)
    label = server.json("GET", "/api/disks/case")["volumes"][0]["label"]
    job = server.json("POST", f"/api/disks/case/volumes/{label}/index", {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    saved = (env / "config" / "sources.json").read_text(encoding="utf-8")
    opened = server.json("POST", f"/api/disks/case/volumes/{label}/open-inner", {"path": "/images/floppy.img"},
                         expect=201)
    name = opened["name"]
    assert name.startswith("inner-") and opened["transient"] and opened["volumes"][0]["fs_type"] == "fat"
    again = server.json("POST", f"/api/disks/case/volumes/{label}/open-inner", {"path": "/images/floppy.img"},
                        expect=201)
    assert again["name"] == name                                # the same image keeps its name
    job = server.json("POST", f"/api/disks/{name}/volumes/0/index", {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    assert "README.TXT" in {row["name"] for row in server.json("GET", vol_url(name, "0", "ls", path="/"))}
    assert (env / "config" / "sources.json").read_text(encoding="utf-8") == saved          # nothing saved
    listed = {d["name"]: d for d in server.json("GET", "/api/disks")}
    assert listed[name]["transient"] and "case" in listed
    for body, status in (({"path": "/images"}, 400), ({"path": "/nope.img"}, 404), ({}, 400)):
        server.json("POST", f"/api/disks/case/volumes/{label}/open-inner", body, expect=status)
    server.json("DELETE", f"/api/disks/{name}", expect=200)
    assert name not in {d["name"] for d in server.json("GET", "/api/disks")}
    server.json("GET", f"/api/disks/{name}", expect=404)
    server.json("POST", "/api/disks", {"name": name, "url": str(evidence)}, expect=201)   # a saved disk by that name
    server.json("POST", f"/api/disks/case/volumes/{label}/open-inner", {"path": "/images/floppy.img"}, expect=409)


def test_formats_not_read_yet_are_refused_by_name_not_read_as_raw():
    """A format not read is named, not read as a raw disk (the cdexp MCP server opened Tracy's VM.vmdk as an empty raw
    disk before cdexp read sparse VMDKs). AFF, VMDK descriptors, qcow (1, 2 and 3) and VDI are read now: a bare AFF
    header (no page size), a descriptor naming no extents, and qcow and VDI headers of zeros are errors naming them."""
    import io

    def header(head: bytes) -> bytes:
        return head.ljust(4096, b"\0")

    vdi = bytearray(header(b"<<< Oracle VM VirtualBox Disk Image >>>\n"))
    vdi[0x40:0x44] = (0xBEDA107F).to_bytes(4, "little")
    cases = {header(b"# Disk DescriptorFile\ncreateType=\"monolithicFlat\"\n"): "VMDK: a descriptor that names no",
             header(b"AFF10\r\n\0"): "AFF", header(b"QFI\xfb\0\0\0\1"): "qcow version 1 image of 2 \\*\\* 0-byte clusters", header(b"QFI\xfb\0\0\0\3"): "qcow2: clusters of", bytes(vdi): "VDI: VDI version 0.0"}
    for data, name in cases.items():
        with pytest.raises(cli.ContainerError, match=name):
            cli._open_container(io.BytesIO(data), "x")
    assert cli._open_container(io.BytesIO(bytes(4096)), "x") is None      # a raw disk is still a raw disk


def test_an_export_stops_before_it_fills_the_disk(tmp_path, monkeypatch):
    """A member that expands to far more than it seemed (a gzip of zeros standing in for a bomb) stops with ENOSPC
    when the free space where the copy is written would fall below the reserve; holes (zero runs) don't count."""
    import errno
    import io

    from cdexp import files

    free = {"bytes": 10 << 30}
    monkeypatch.setattr(files, "_free_space", lambda out: free["bytes"] - out.tell())   # shrinks as it is written
    monkeypatch.setattr(files, "stream", lambda volume, disk, entry, **kw: iter([b"x" * (1 << 20)] * 300))
    entry = {"path": "/bomb.bin", "size": 300 << 20, "ref": 1, "kind": "file", "streams": None}
    out = io.BytesIO()
    assert files.extract(None, None, entry, out)["size"] == 300 << 20          # 10 GiB free: copied
    free["bytes"] = (1 << 30) + (100 << 20)                                    # the reserve plus 100 MiB
    with pytest.raises(OSError) as stopped:
        files.extract(None, None, entry, io.BytesIO())
    assert stopped.value.errno == errno.ENOSPC and "kept free" in str(stopped.value)


def test_learning_a_compressed_files_size_reports_progress_and_can_be_cancelled(env, server, tmp_path, monkeypatch):  # noqa: F811
    """A .gz of unknown size is decompressed once to learn its size: the index build reports progress while it does,
    and the GUI's index job (now cancellable) stops there when cancelled, so a decompression bomb costs a click."""
    from cdexp.archive import stream
    from cdexp.gui import jobs

    monkeypatch.setattr(stream, "PROGRESS_EVERY", 1 << 20)
    bomb = tmp_path / "zeros.img.gz"
    with gzip.open(bomb, "wb") as out:
        for _ in range(16):
            out.write(bytes(1 << 20))
    seen = []
    with stream.progress_hook(seen.append):
        assert stream.Decompressed(_open(bomb, "rb"), 0, None, stream.FACTORIES["gzip"], multi="gzip").size == 16 << 20
    assert seen and seen[0] >= 1 << 20 and all(b > a for a, b in zip(seen, seen[1:]))
    original = jobs.Job.__init__

    def cancelled_at_once(self, *args, **kwargs):
        original(self, *args, **kwargs)
        if self.kind == "index":
            self.cancel_requested.set()

    monkeypatch.setattr(jobs.Job, "__init__", cancelled_at_once)
    server.json("POST", "/api/disks", {"name": "bomb", "url": str(bomb)}, expect=201)
    job = server.json("POST", "/api/disks/bomb/volumes/0/index", {}, expect=202)["job"]
    assert job["cancellable"]
    assert server.wait_job(job["id"])["status"] == "cancelled"
    assert not server.json("GET", "/api/disks/bomb")["volumes"][0].get("indexed")



def test_gui_opens_an_image_inside_an_image_it_opened(env, server, tmp_path):  # noqa: F811
    """The cdexp MCP server's 2026-10-21 ask: open-inner on an inner disk (a zip inside an opened VMDK). Here a zip in
    a zip on a saved disk, holding a floppy image: three levels, each through open-inner, nothing saved; and nesting
    is bounded."""
    import io

    floppy = gzip.decompress((HERE.parent / "floppy-1440.img.gz").read_bytes())
    middle = io.BytesIO()
    with zipfile.ZipFile(middle, "w") as z:
        z.writestr("disks/floppy.img", floppy)
    evidence = tmp_path / "evidence.zip"
    with zipfile.ZipFile(evidence, "w") as z:
        z.writestr("images/middle.zip", middle.getvalue())
    server.json("POST", "/api/disks", {"name": "case", "url": str(evidence)}, expect=201)
    saved = (env / "config" / "sources.json").read_text(encoding="utf-8")

    def open_in(disk, path):
        label = server.json("GET", f"/api/disks/{disk}")["volumes"][0]["label"]
        job = server.json("POST", f"/api/disks/{disk}/volumes/{label}/index", {}, expect=202)["job"]
        assert job is None or server.wait_job(job["id"])["status"] == "done"
        return server.json("POST", f"/api/disks/{disk}/volumes/{label}/open-inner", {"path": path}, expect=201)
    middle_disk = open_in("case", "/images/middle.zip")
    assert middle_disk["volumes"][0]["fs_type"] == "archive"
    floppy_disk = open_in(middle_disk["name"], "/disks/floppy.img")
    assert floppy_disk["volumes"][0]["fs_type"] == "fat" and floppy_disk["transient"]
    label = floppy_disk["volumes"][0]["label"]
    job = server.json("POST", f"/api/disks/{floppy_disk['name']}/volumes/{label}/index", {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    assert "README.TXT" in {r["name"] for r in server.json("GET", vol_url(floppy_disk["name"], label, "ls", path="/"))}
    assert (env / "config" / "sources.json").read_text(encoding="utf-8") == saved          # nothing saved at any level
    # Closing the middle image leaves the floppy open: its source names the saved disk, not the middle's handles
    server.json("DELETE", f"/api/disks/{middle_disk['name']}", expect=200)
    assert "hello from a floppy" in server.request("GET", vol_url(floppy_disk["name"], label, "download",
                                                                  path="/README.TXT"))[1].decode()
    from cdexp.gui import server as server_module

    original = server_module.MAX_NESTING
    server_module.MAX_NESTING = 2
    try:
        server.json("POST", f"/api/disks/{floppy_disk['name']}/volumes/0/open-inner", {"path": "/README.TXT"},
                    expect=400)                                             # a third inner: level: refused
    finally:
        server_module.MAX_NESTING = original
    # Removing the saved disk closes every image opened from it, at any depth (their next reopen would fail)
    removed = server.json("DELETE", "/api/disks/case", expect=200)
    assert removed["closed"] == [floppy_disk["name"]]
    assert {floppy_disk["name"], "case"}.isdisjoint(d["name"] for d in server.json("GET", "/api/disks"))


def test_a_nested_image_keeps_its_outer_url_redacted(env, server, tmp_path, range_server):  # noqa: F811
    """The commit security review (2026-10-23): an image opened from a transient disk added by URL names that URL in
    its own source; closing the outer disk released the URL's redaction while the inner one still used it. The inner
    image now holds it too, and releases it when it is closed."""
    import io

    from cdexp.gui.state import held_secrets

    floppy = gzip.decompress((HERE.parent / "floppy-1440.img.gz").read_bytes())
    evidence = tmp_path / "evidence.zip"
    with zipfile.ZipFile(evidence, "w") as z:
        z.writestr("images/floppy.img", floppy)
    url = range_server(evidence)
    outer = server.json("POST", "/api/disks", {"name": "web", "url": url, "transient": True}, expect=201)["name"]
    label = server.json("GET", f"/api/disks/{outer}")["volumes"][0]["label"]
    job = server.json("POST", f"/api/disks/{outer}/volumes/{label}/index", {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    inner = server.json("POST", f"/api/disks/{outer}/volumes/{label}/open-inner", {"path": "/images/floppy.img"},
                        expect=201)["name"]
    secret = "sv=test&sig=SECRET"
    assert any(secret in held for held in held_secrets())
    server.json("DELETE", f"/api/disks/{outer}", expect=200)
    assert any(secret in held for held in held_secrets())          # the inner image still names the URL
    server.json("DELETE", f"/api/disks/{inner}", expect=200)
    assert not any(secret in held for held in held_secrets())


def test_zip_member_times_say_where_they_come_from():
    """The cdexp MCP server's round 32: a zip member's MS-DOS time is the writer's local clock (no zone) and was taken
    for UTC. Info-ZIP's old Unix field (0x5855) is read too; each member says where its time comes from, and the
    archive counts the members with only an MS-DOS time."""
    import io
    import struct
    import zipfile

    from cdexp.archive import open_archive

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(zipfile.ZipInfo("dos.txt", (2015, 3, 24, 9, 0, 0)), "dos")
        ux = zipfile.ZipInfo("ux.txt", (2015, 3, 24, 9, 0, 0))
        ux.extra = struct.pack("<HHII", 0x5855, 8, 1427200000, 1427190000)        # accessed, modified
        z.writestr(ux, "ux")
    fs = open_archive(io.BytesIO(buf.getvalue()))
    found = {m.name: m for m in fs.entries()}
    assert found["dos.txt"].info["time"].startswith("MS-DOS time: the writer's local clock")
    assert (found["ux.txt"].mtime, found["ux.txt"].atime) == (1427190000 * 10 ** 9, 1427200000 * 10 ** 9)
    assert found["ux.txt"].info["time"] == "UTC (the Info-ZIP Unix extra field, 0x5855)"
    assert "1 member time(s) MS-DOS only" in fs.describe()


def test_check_archive_on_an_archive_file_inside_a_volume(env, tmp_path, capsys):  # noqa: F811
    """The cdexp MCP server's round 19: check-archive --path checks a zip stored as a file in a volume (here the
    volume of an archive opened as the disk: a zip inside a zip), read where it lies; a damaged member is found."""
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as z:
        z.writestr("sub/", "")                              # a folder: a member with no row of its own
        z.writestr("a.txt", "hello\n" * 100)
        z.writestr("b.bin", bytes(range(256)) * 40)
    good = inner.getvalue()
    bad = bytearray(good)
    at = good.find(bytes(range(256)))
    bad[at + 10] ^= 0xFF                                   # b.bin's stored bytes, its CRC-32 now wrong
    outer = tmp_path / "outer.zip"
    with zipfile.ZipFile(outer, "w", compression=zipfile.ZIP_STORED) as z:
        z.writestr("docs/good.zip", good)
        z.writestr("docs/bad.zip", bytes(bad))
        z.writestr("docs/readme.txt", "not an archive")
    cli.main(["check-archive", str(outer), "--path", "/docs/good.zip", "--json"])
    report = json.loads(capsys.readouterr().out)
    assert report["counts"] == {"ok": 2} and report["archive"].startswith("/docs/good.zip in volume 0: zip archive")
    # the description counts every member (3), the rows the files (2): folders says why (the MCP server's r1112)
    assert report["folders"] == 1 and len(report["members"]) == 2
    with pytest.raises(SystemExit, match="1 member"):
        cli.main(["check-archive", str(outer), "--path", "/docs/bad.zip"])
    assert "[bad] /b.bin" in capsys.readouterr().out
    with pytest.raises(SystemExit, match="not an archive this reads"):
        cli.main(["check-archive", str(outer), "--path", "/docs/readme.txt"])
    with pytest.raises(SystemExit, match="not found"):
        cli.main(["check-archive", str(outer), "--path", "/docs/none.zip"])
    # A folder (the cdexp MCP server's eval runs of 2026-11-04): every archive under it, each row naming its own;
    # files that are not archives are passed over
    with pytest.raises(SystemExit, match="1 member"):
        cli.main(["check-archive", str(outer), "--path", "/docs", "--json"])
    report = json.loads(capsys.readouterr().out)
    assert report["counts"] == {"ok": 3, "bad": 1} and report["archive"] == "folder /docs in volume 0"
    assert sorted(a["path"] for a in report["archives"]) == ["/docs/bad.zip", "/docs/good.zip"]
    assert [a["folders"] for a in report["archives"]] == [1, 1]
    assert {(m["archive"], m["path"], m["status"]) for m in report["members"]} == {
        ("/docs/good.zip", "/a.txt", "ok"), ("/docs/good.zip", "/b.bin", "ok"), ("/docs/bad.zip", "/a.txt", "ok"),
        ("/docs/bad.zip", "/b.bin", "bad")}
    with pytest.raises(SystemExit):
        cli.main(["check-archive", str(outer), "--path", "/docs"])
    assert "[bad] /docs/bad.zip :: /b.bin" in capsys.readouterr().out


def test_gui_check_archive_with_a_path(env, server, tmp_path):  # noqa: F811
    """The analysis route takes `path` too (an archive file in the volume), and says which file it checked."""
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as z:
        z.writestr("a.txt", "hello\n")
    outer = tmp_path / "outer.zip"
    with zipfile.ZipFile(outer, "w") as z:
        z.writestr("in/inner.zip", inner.getvalue())
    server.json("POST", "/api/disks", {"name": "nest", "url": str(outer)}, expect=201)
    job = server.json("POST", "/api/disks/nest/volumes/0/index", {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    job = server.json("POST", "/api/disks/nest/volumes/0/analysis/check-archive", {"path": "/in/inner.zip"},
                      expect=202)["job"]
    done = server.wait_job(job["id"])
    assert done["status"] == "done" and done["message"].startswith("1 row(s)")
    result = server.json("GET", f"/api/jobs/{job['id']}/result?offset=0&limit=5")
    assert result["summary"]["archive"].startswith("/in/inner.zip in volume 0:")


def test_check_archive_reads_a_member_recorded_as_a_fifo():
    """Info-ZIP's `zip out.zip -` stores what it read from a pipe with the pipe's mode: the member holds data and its
    CRC is recorded, so check-archive checks it, and says what it was recorded as (seen on a 4.4 GB member)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        info = zipfile.ZipInfo("-")
        info.create_system = 3
        info.external_attr = 0o010660 << 16          # prw-rw----
        z.writestr(info, b"piped data " * 100)
        fifo = zipfile.ZipInfo("empty-fifo")
        fifo.create_system = 3
        fifo.external_attr = 0o010644 << 16
        z.writestr(fifo, b"")
    buf.seek(0)
    fs = open_archive(buf)
    assert {m.path: m.kind for m in fs.entries()} == {"/-": "other", "/empty-fifo": "other"}
    rows = {r["path"]: r for r in check(fs)}
    assert set(rows) == {"/-"}                         # the empty FIFO holds nothing to check
    assert rows["/-"]["status"] == "ok"
    assert rows["/-"]["detail"] == "recorded as a FIFO, not a regular file"

    buf = io.BytesIO(buf.getvalue().replace(b"piped data", b"piped dat4", 1))   # one stored byte changed
    rows = {r["path"]: r for r in check(open_archive(buf))}
    assert rows["/-"]["status"] == "bad"


@pytest.mark.parametrize("first", ["enc-p.part1.rar", "enc-hp.part1.rar", "enc-solid-hp.part1.rar", "stored-p.part1.rar"])
def test_encrypted_rar5_volume_sets(first, monkeypatch, tmp_path):
    """Sets made with RARLAB's rar 7.23 (research log 98): a member in more than one volume is one cipher stream
    over its pieces, which end where their volumes do and not on an AES block, and only the last piece's header
    has the file's checksum (keyed with -p). Each piece had been decrypted from its own header's IV, whole blocks
    only, and a middle piece's checksum taken for the file's: such members read wrong, or failed. Read here with no
    bsdtar or 7-Zip, in reverse order, and checked."""
    import tempfile

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setenv("PATH", "/nonexistent")
    made, real = [], tempfile.TemporaryFile
    monkeypatch.setattr(tempfile, "TemporaryFile", lambda *a, **k: made.append(real(*a, **k)) or made[-1])
    want = json.loads((HERE / "rar7" / "manifest.json").read_text(encoding="utf-8"))
    disk = cli.open_any(str(HERE / "rar7" / first))
    assert len(disk.disks) == want["sets"][first]
    volume = get_volume(disk, "0")
    if "-hp" in first:
        with pytest.raises(ArchiveError, match="wrong password"):
            open_archive(volume.fh, "rar", password="nope")
    fs = open_archive(volume.fh, "rar", password=["nope", want["password"]])
    got = {m.path: m for m in fs.entries() if m.path in want["files"]}
    assert set(got) == (set(want["files"]) if first != "stored-p.part1.rar" else {"/random.bin"})
    assert max(len(m.info["_segments"]) for m in got.values()) >= 2          # a member does cross a volume's end
    for path, member in sorted(got.items(), reverse=True):
        assert hashlib.sha256(_read(fs, member)).hexdigest() == want["files"][path], (first, path)
    assert {r["status"] for r in check(fs)} == {"ok"}
    # each member's temporary file closed once read: by the reads above, check-archive and the MAC check
    # (verify), which had left theirs to the garbage collector
    assert all(f.closed for f in made), sum(not f.closed for f in made)
    if "-hp" not in first:      # the names are readable without the password; the data is not
        locked = open_archive(get_volume(cli.open_any(str(HERE / "rar7" / first)), "0").fh, "rar", password="nope")
        with pytest.raises(ArchiveError, match="wrong password"):
            locked.open(next(m for m in locked.entries() if m.path == "/random.bin")).read()


def test_rar7_compression_is_named_and_what_reads_it_is_said(monkeypatch):
    """RAR 7.23's -md8g archive of a 4.4 GB file (research log 98): RAR 7 compression, a 4,224 MiB dictionary.
    cdexp's decoder does not read it, bsdtar 3.7.7 and 7-Zip 26.05 refuse it, and RARLAB's unrar unpacks it (test_rar7_unpack.py): the
    method says what it is, the refusal says what reads it, and the memory a tool is allowed is bounded by this
    machine's, since the dictionary's size is the archive's word."""
    from cdexp.archive import external
    from cdexp.archive import rar as rarmod

    fs = open_archive(_open(HERE / "rar7" / "far-md8g.rar", "rb"))
    (member,) = list(fs.entries())
    assert member.size == 4_400_537_645 and member.info["method"] == "normal (RAR 7 compression, a 4224 MiB dictionary)"
    assert rarmod._dict_size(5, member) == 4224 << 20
    assert rarmod._dict5(4 << 10 | 3 << 7) == 2 << 20 and rarmod._dict5(3 << 10) == 1 << 20       # RAR 5's own
    monkeypatch.setattr(external, "physical_memory", lambda: 64 << 30)
    assert external._memory_switch(fs, member) == ["-smemx6g"]
    for memory in (8 << 30, None):                      # a machine too small, or one that cannot say
        monkeypatch.setattr(external, "physical_memory", lambda memory=memory: memory)
        with pytest.raises(ArchiveError, match="more than half of this machine's"):
            external._memory_switch(fs, member)
    small = open_archive(_open(HERE / "libarchive" / "rar5_solid.rar", "rb"))
    assert external._memory_switch(small, next(iter(small.entries()))) == []
    monkeypatch.undo()
    monkeypatch.setenv("PATH", "/nonexistent")
    with pytest.raises(ArchiveError, match="install RARLAB's unrar to read it"):
        fs.open(member)


def test_a_damaged_gzip_stream_is_a_bad_row_not_an_error(tmp_path, capsys):
    """Black-box finding 5 (tests/blackbox): a bare .gz whose CRC or data was damaged stopped check-archive with an
    unexpected error (exit status 2) instead of a bad row and status 1."""
    import gzip as _gzip

    data = bytearray(_gzip.compress(bytes(range(256)) * 400, mtime=0))
    data[-8] ^= 1                                                    # its CRC-32
    (tmp_path / "bad.bin.gz").write_bytes(bytes(data))
    with pytest.raises(SystemExit, match="1 member"):
        cli.main(["check-archive", "--csv", str(tmp_path / "bad.bin.gz")])
    out = capsys.readouterr().out
    assert any(line.startswith("bad,") and ",(archive)," in line for line in out.splitlines()), out
    assert "cannot be listed: corrupt compressed data" in out


def test_a_decompressed_members_temporary_file_is_closed_once_read(tmp_path, monkeypatch):
    """Self-serve item 6: a RAR member is decompressed into a temporary file, which files.stream closes once read
    (it was left to the garbage collector, and on Windows an open temporary file stays on disk until then)."""
    import tempfile

    made = []
    real = tempfile.TemporaryFile

    def tracked(*args, **kwargs):
        made.append(real(*args, **kwargs))
        return made[-1]

    monkeypatch.setattr(tempfile, "TemporaryFile", tracked)
    disk, volume, idx = _indexed(HERE / "libarchive" / "rar_compress_best.rar", tmp_path)
    rows = [r for r in idx.db.execute("SELECT * FROM entries WHERE kind = 'file'")]
    assert rows
    for row in rows:
        data = b"".join(files.stream(volume, disk, row))
        assert len(data) == row["size"]
    assert made and all(f.closed for f in made)


def test_a_member_whose_read_fails_closes_its_temporary_file(tmp_path, monkeypatch):
    """And on the error paths: a RAR member whose compressed bytes cannot be read part way (here made to fail)
    raises, its temporary file closed rather than left open until collected (it was, for every error but a
    decoder's own)."""
    import tempfile

    from cdexp.archive import rar

    made = []
    real = tempfile.TemporaryFile

    def tracked(*args, **kwargs):
        made.append(real(*args, **kwargs))
        return made[-1]

    def failing(self, member, password):
        def read(n):
            raise OSError("the image could not be read here")
        return read

    disk, volume, idx = _indexed(HERE / "libarchive" / "rar_compress_best.rar", tmp_path)
    row = next(r for r in idx.db.execute("SELECT * FROM entries WHERE kind = 'file' AND size > 0"))
    monkeypatch.setattr(tempfile, "TemporaryFile", tracked)
    monkeypatch.setattr(rar.RarFS, "_reader", failing)
    with pytest.raises(OSError, match="could not be read"):
        b"".join(files.stream(volume, disk, row))
    assert made and all(f.closed for f in made)


def test_physical_memory_is_known_on_every_platform():
    """RAR 7's large dictionaries are tried only within half the machine's memory: a machine that cannot say refuses
    them all. On Windows it is asked of GlobalMemoryStatusEx (there is no sysconf); before 2026-12-02 Windows
    answered None."""
    memory = external.physical_memory()
    assert memory is not None and 256 << 20 < memory < 1 << 50


def test_a_guest_clock_is_anchored_to_the_hosts_last_write(tmp_path, monkeypatch, capsys):
    """The MCP server's round r1203, ask 3: a guest clock with no logged correction. An inner image's last shutdown
    (the guest's clock) against the outer file's last write (the host's), the offset said as an anchor."""
    import calendar

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    floppy = gzip.decompress((HERE.parent / "floppy-1440.img.gz").read_bytes())
    nested = tmp_path / "evidence.zip"
    with zipfile.ZipFile(nested, "w") as z:
        z.writestr(zipfile.ZipInfo("vm/disk.img", date_time=(2024, 3, 1, 12, 0, 0)), floppy)
    outer = cli.outer_modified(f"inner:{nested}#/vm/disk.img")
    host = calendar.timegm((2024, 3, 1, 12, 0, 0)) * 10 ** 9
    assert outer["modified"] == host and outer["path"] == "/vm/disk.img" and outer["fs_type"] == "archive"
    assert cli.outer_modified(str(nested)) is None                       # not an inner image: nothing to anchor
    ahead = cli.guest_clock(host + 3_725 * 10 ** 9, outer)
    assert ahead["offset_seconds"] == 3725 and "ahead by that much" in ahead["note"]
    assert "archive member's (a ZIP's)" in ahead["note"]                 # its local clock, said
    # the MCP server's round r1216: a small offset read as "the clock was right"; it says it covers the last session
    assert "It measures the last session only" in ahead["note"]
    assert cli.guest_clock(host - 90 * 10 ** 9, outer)["offset_seconds"] == -90
    assert cli.guest_clock(None, outer) is None
    lines = cli.guest_clock_lines(ahead)
    told = next(line for line in lines if line.startswith("guest clock:"))
    assert told.startswith("guest clock:     +3725 s against the host: last shutdown 2024-03-01T13:02:05Z (guest)")
    assert cli.guest_clock_lines(None) == []
    # cmd_system passes the anchor on: the finding find_system gives carries it
    monkeypatch.setattr(cli, "outer_modified", lambda source: outer)
    seen = {}
    # cmd_system through the real _registry_view: the anchor from the session's source, not args (x64's run at
    # 3474e3ea: args with no disk failed)
    from cdexp import winsys

    fake = cli.SimpleNamespace(volume=cli.SimpleNamespace(label="1", fs_type="ntfs"), disk=None, index=None,
                               close=lambda: None, source=f"inner:{nested}#/vm/disk.img")
    monkeypatch.setattr(cli, "Session", lambda args: fake)
    monkeypatch.setattr(winsys, "find_system", lambda volume, disk, index: [{"shutdown_time": host + 60 * 10 ** 9}])
    cli.cmd_system(cli.SimpleNamespace(json=True))
    found = json.loads(capsys.readouterr().out)["found"]
    assert found[0]["guest_clock"]["offset_seconds"] == 60


def test_rar_2_0_compression_is_named_and_read_through_unrar(monkeypatch):
    """RAR 2.50 for DOS's archive (fixtures/archives/rar20, made under DOSBox-X on 2026-12-06): RAR 1.5 to 2.6
    compression, which cdexp's decoder (RAR 2.9 on) does not read and bsdtar 3.7.7 and Homebrew's 7-Zip refuse
    ("Prefix found", "Unsupported Method"). Listed from its headers; without unrar the refusal names the format and
    what reads it; with unrar, each member's bytes are the ones packed."""
    fs = open_archive(_open(HERE / "rar20" / "rar250-dos.rar", "rb"))
    members = {m.path: m for m in fs.entries()}
    assert set(members) == {"/IN", "/IN/NOTES.TXT", "/IN/TONE.WAV"}     # its folder, made from the names
    notes = members["/IN/NOTES.TXT"]
    assert notes.size == 3480 and notes.info["_unpver"] == 20 and notes.info["note"] == "needs RAR 2.0 to extract"
    unrar = shutil.which("unrar")
    monkeypatch.setenv("PATH", "/nonexistent")
    with pytest.raises(ArchiveError, match=r"install RARLAB's unrar to read it \(bsdtar and 7-Zip do not unpack RAR "
                                           r"2.0 compression\)"):
        fs.open(notes)
    if unrar is None:
        pytest.skip("unrar is not installed: the members are not unpacked")
    monkeypatch.setenv("PATH", str(Path(unrar).parent))
    want = {"/IN/NOTES.TXT": "f6f556ca345606e74b13d29dfd1f54f248a63e2507997a32a5ffa27f5a700fd1",
            "/IN/TONE.WAV": "6fd70667d29666b803ea37c0b1c211c03af928ac55d59100edebdde6e99984eb"}
    for path, digest in want.items():
        with fs.open(members[path]) as out:
            assert hashlib.sha256(out.read()).hexdigest() == digest, path


def test_a_leading_letter_and_colon_is_a_drive_only_before_a_separator():
    # Windows x64's Unicode check (2026-12-14): a zip member a:b?c*d<e>f|g.txt, stored by a Unix tool, listed as
    # /b?c*d<e>f|g.txt (drive a: in a note). A drive is a letter, a colon and a separator; anything else is the name.
    from cdexp.archive import split_name

    assert split_name("a:b.txt", False) == (["a:b.txt"], None)
    assert split_name("C:", False) == (["C:"], None)
    assert split_name("C:/win/path.txt", False) == (["win", "path.txt"], "stored with drive C:")
    assert split_name("C:\\win\\path.txt", True) == (["win", "path.txt"], "stored with drive C:")
    assert split_name("C:\\win\\path.txt", False) == (["C:\\win\\path.txt"], None)     # a backslash is a name's, on Unix


def test_a_cabinet_name_without_its_nul_is_refused():
    """The engineering review's D-523 (2026-12-15): _cstring gave end + 1 == 0 when a name had no NUL, so the folder
    table was then read from the header's start. A name that runs past the header is an ArchiveError."""
    from cdexp.archive import ArchiveError, cab

    assert cab._cstring(b"prev.cab\0next", 0) == ("prev.cab", 9)
    with pytest.raises(ArchiveError, match="no NUL"):
        cab._cstring(b"prev.cab without its end", 0)


def test_an_empty_password_is_tried_and_a_read_past_the_end_sets_no_size(tmp_path):
    """The engineering review's D-525 (2026-12-15): check-archive tested `fs.password and ...`, so an empty password
    (a real one, for an archive encrypted with it) left every encrypted member "unchecked"; and IndexedGzip.read
    took a read that found nothing, from past the end, for the end, recording a size too large."""
    import types
    import zlib

    from cdexp.archive import Member
    from cdexp.archive.stream import IndexedGzip

    data = b"secret"
    member = Member("a.txt", "file", len(data), 1, info={"encrypted": "ZipCrypto", "crc32": zlib.crc32(data)})
    fs = types.SimpleNamespace(reading_order=list, entries=lambda: [member], problems=[], kind="zip", password="", decrypts=True,
                               open=lambda m: io.BytesIO(data))
    row, = [r for r in check(fs) if r["path"] != "(archive)"]
    assert row["status"] == "ok", row
    gz = IndexedGzip.__new__(IndexedGzip)
    gz.gz = types.SimpleNamespace(seek=lambda at: at, read=lambda n: b"")
    gz._size, gz.pos, gz._save = None, 10_000, lambda at_least=1: None
    assert gz.read(100) == b"" and gz._size is None


def test_check_archive_says_each_phase_and_progress_by_time(monkeypatch):
    """The MCP server's round r1221 (the USB case): a 6-member zip ran 85 s, 60 of them with no progress shown, as
    progress came every 200 members. Each phase is said, and progress at least every PROGRESS_SECONDS."""
    from cdexp import archive
    from cdexp.archive import check as checker

    said = []
    clock = iter(range(0, 10_000, 7))                    # each member read takes 7 s
    monkeypatch.setattr(checker.time, "monotonic", lambda: next(clock))
    with open(HERE / "basic.zip", "rb") as fh:
        rows = list(checker.check(archive.open_archive(fh, name_hint="basic.zip"), log=said.append))
    assert said[0] == "listing the archive's members" and said[1].startswith("checking ")
    progress = [s for s in said if s.startswith("  ")]
    assert rows and len(progress) >= len([r for r in rows if not r["path"].startswith("(")]) - 1, said


def test_a_sources_name_is_the_last_part_of_its_path_on_windows_too(monkeypatch):
    """The Windows x64 session, 2026-12-28: "split into 2 parts (C:\\...\\split.swm ...)", the whole path of the examiner's folder."""
    import ntpath
    import os

    from cdexp import ad1, ewf, parts
    from cdexp.names import file_name

    class Held:
        size = 3
    monkeypatch.setattr(os.path, "basename", ntpath.basename)
    whole = r"C:\Users\someone\case\split.swm"
    assert parts.ConcatDisk([Held()] * 2, [whole, whole]).describe() == "split into 2 parts (split.swm ...)"
    assert parts.ConcatDisk([Held()] * 2, ["https://host/a/set.001?sig=a/b", "x"]).describe() == "split into 2 parts (set.001 ...)"
    assert ewf._short(whole) == "split.swm" == file_name("C:/case/split.swm")
    with pytest.raises(ad1.Ad1Error, match="is named X.ad1, not 'split.swm'"):
        ad1.segment_names(whole, 2)
    # what is inside evidence is not a path of this computer: "\\" can be part of a name there
    assert parts.ConcatDisk([Held()] * 2, [r"/share/a\b.001", "x"], inside=True).describe() == r"split into 2 parts (a\b.001 ...)"
    assert file_name(r"inner:C:\case\e.dd#1:/share/a\b?.001") == r"a\b?.001"
    assert file_name("inner:https://host/e.zip?sig=ab/cd#1") == "e.zip"        # no part of a signature


def _traditional(password: bytes, contents: bytes, method: int, salt: bytes = bytes(11)) -> bytes:
    """A zip with one member in ZipCrypto, as a program makes it that writes the password in the code page of its system."""
    from cdexp.archive.crypto import _Keys

    crc, packed = zlib.crc32(contents), contents
    if method == 8:
        deflater = zlib.compressobj(wbits=-15)
        packed = deflater.compress(contents) + deflater.flush()
    plain, keys, out = salt + bytes([crc >> 24]) + packed, _Keys(password), bytearray()
    for byte in plain:                      # decrypting a guess of 0 gives the key's byte, and the keys then go on with the plain one
        stream = keys.copy().decrypt(b"\0")[0]
        out.append(byte ^ stream)
        keys.decrypt(bytes([byte ^ stream]))
    head = struct.pack("<HHHHHIIIHH", 20, 1, method, 0, 33, crc, len(out), len(contents), 5, 0)
    local = b"PK\x03\x04" + head + b"a.txt" + bytes(out)
    central = b"PK\x01\x02" + struct.pack("<H", 20) + head + struct.pack("<HHHII", 0, 0, 0, 0, 0) + b"a.txt"
    return local + central + b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, 1, 1, len(central), len(local), 0)


@pytest.mark.parametrize(("password", "page"), [
    ("\u043f\u0430\u0440\u043e\u043b\u044c", "cp866"), ("\u043f\u0430\u0440\u043e\u043b\u044c", "cp1251"), ("\u043f\u0430\u0440\u043e\u043b\u044c", "koi8-r"), ("za\u017c\u00f3\u0142\u0107", "cp852"), ("za\u017c\u00f3\u0142\u0107", "cp1250"),
    ("\u65e5\u672c\u8a9e", "cp932"), ("\u5bc6\u7801", "gbk"), ("\ube44\ubc00\ubc88\ud638", "cp949"), ("\u03ba\u03c9\u03b4\u03b9\u03ba\u03cc\u03c2", "cp737"), ("caf\u00e9", "cp850"), ("caf\u00e9", "cp1252"), ("cafe\u0301", "utf-8"), ("\u20ac5", "cp1252")])
def test_a_password_is_tried_in_the_code_page_of_the_system_that_wrote_the_zip(tmp_path, password, page):
    """Windows Explorer writes it in the DOS code page and WinZip in that of Windows: the right password of a Russian zip was called wrong."""
    import unicodedata

    for typed in {password, unicodedata.normalize("NFC", password), unicodedata.normalize("NFD", password)}:          # a Mac can give a letter and its accent apart
        for method, contents in ((0, b"stored text"), (8, b"text, " * 50)):
            fs = open_archive(io.BytesIO(_traditional(password.encode(page), contents, method)), password=typed)
            assert fs.open(fs.lookup("/a.txt")).read() == contents, method


@pytest.mark.parametrize("method", [0, 8])
def test_of_two_forms_that_pass_the_check_of_one_byte_the_contents_tell_the_right_one(method):
    """That byte is right by chance in 1 of 256 wrong passwords: the first form that passed was taken, and its text was noise."""
    from cdexp.archive.crypto import ZipCryptoStream

    password, found = "\u043f\u0430\u0440\u043e\u043b\u044c", 0
    for n in range(4000):
        contents = b"text %d, " % n * 9
        data = _traditional(password.encode("cp1251"), contents, method, random.Random(n).randbytes(11))
        start, crc = 35, zlib.crc32(contents)
        try:
            ZipCryptoStream(io.BytesIO(data), start, 60, password.encode("cp866"), crc >> 24)         # cp866 is tried before cp1251
        except ArchiveError:
            continue
        found += 1
        fs = open_archive(io.BytesIO(data), password=password)
        assert fs.open(fs.lookup("/a.txt")).read() == contents
        if found == 3:
            break
    assert found


def test_a_password_of_usual_letters_has_one_form():
    from cdexp import codepages

    assert codepages.password_forms("infected") == [b"infected"]
    forms = codepages.password_forms("\u043f\u0430\u0440\u043e\u043b\u044c")
    assert forms[0] == "\u043f\u0430\u0440\u043e\u043b\u044c".encode() and len(forms) == len(set(forms)) < 25
