"""Archives as volumes (cdexp/archive/): zip, tar (plain, gzip, bzip2, xz), single compressed files, 7z, cab and RAR;
and inner: sources (a disk image inside an archive, an archive inside a file system).

Fixtures: tests/fixtures/archives/ from make-archives.py (archives.json says what each holds), and
tests/fixtures/archives/libarchive/ (libarchive's own test archives; libarchive.json, see its README).
"""

import gzip
import hashlib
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

import pytest

from cdexp import cli, files, index
from cdexp.archive import ArchiveError, open_archive, recognize
from cdexp.archive.stream import CHECKPOINT, Decompressed, gzip_member
from cdexp.blob import LocalDisk, RemoteDisk
from cdexp.disk import get_volume, volumes

from test_gui import env, server, vol_url  # noqa: F401 (fixtures)

HERE = Path(__file__).parent / "fixtures" / "archives"
MANIFEST = json.loads((HERE / "archives.json").read_text(encoding="utf-8"))
CORPUS = json.loads((HERE / "libarchive" / "libarchive.json").read_text(encoding="utf-8"))
EXTERNAL = bool(shutil.which("bsdtar") or shutil.which("7zz") or shutil.which("7z"))
WHEN = 1714979289


def _indexed(path: Path, tmp_path: Path):
    disk = LocalDisk(str(path))
    volume = get_volume(disk, "0")
    db = tmp_path / f"{path.name}.db"
    index.build_index(volume, disk, db, log=lambda *_: None)
    return disk, volume, index.open_index(db)


def _fields(out: str) -> dict:
    """`cdexp stat` output as {label: value} (labels and values are separated by two or more spaces)."""
    return dict(re.split(r"\s{2,}", line.strip(), maxsplit=1) for line in out.splitlines() if re.search(r"\S\s{2,}\S", line))


def _contents(volume, disk, row) -> bytes:
    out = io.BytesIO()
    files.extract(volume, disk, row, out)
    return out.getvalue()


@pytest.mark.parametrize("name", sorted(MANIFEST))
def test_fixture_archives_list_and_read(name, tmp_path):
    if name == "ppmd.7z" and not EXTERNAL:
        pytest.skip("PPMd is read through bsdtar or 7-Zip")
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
            method = member.info.get("_method")
            through_tool = (name.startswith("rar") and method not in (0, None)) or "BCJ2" in member.info.get("method", "")
            if through_tool and not EXTERNAL:
                continue
            try:
                data = fs.open(fs.entry(member.ref)).read()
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
    tricky = open_archive(open(HERE / "tricky.zip", "rb"))
    assert "1024 bytes before it" in tricky.summary()
    by_path = {m.path: m for m in tricky.entries()}
    assert dict(tricky.details(by_path["/abs.txt"]))["note"] == "stored with an absolute path"
    assert dict(tricky.details(by_path["/win/path.txt"]))["note"] == "stored with drive C:"
    assert dict(tricky.details(by_path["/dup.txt;1"]))["copies"] == "copy 1 of 2 stored with this path"
    assert dict(tricky.details(by_path["/secret.txt"]))["encrypted"] == "ZipCrypto (traditional PKWARE)"
    assert "implied by the paths below it" in dict(tricky.details(by_path["/deep/a"]))["note"]
    names = open_archive(open(HERE / "names.zip", "rb"))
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
    fs = open_archive(open(HERE / "pax.tar.gz", "rb"))
    ref = next(m.ref for m in open_archive(open(HERE / "pax.tar.gz", "rb")).members() if m.stored == "docs/notes.txt")
    member = fs.entry(ref)
    assert fs._members is None and member.stored == "docs/notes.txt"
    assert hashlib.sha256(fs.open(member).read()).hexdigest() == MANIFEST["pax.tar.gz"]["/docs/notes.txt"]["sha256"]
    concat = open_archive(open(HERE / "concat.tar.gz", "rb"))
    concat.entries()
    assert concat.fh.members == 2 and "2 concatenated gzip streams" in concat.describe()


def test_sparse_tar_reads_holes_as_zeros(tmp_path):
    fs = open_archive(open(HERE / "sparse.tar", "rb"))
    member = fs.entries()[0]
    assert member.info["method"].startswith("sparse")
    data = fs.open(member).read()
    assert data[:5] == b"start" and data[-3:] == b"end" and not data[5:-3].strip(b"\0")


def test_7z_crcs_and_methods():
    seen = set()
    for name in ("solid.7z", "nonsolid.7z", "deflate.7z", "copy.7z", "bcj-lzma.7z"):
        fs = open_archive(open(HERE / name, "rb"))
        seen.add(fs.summary())
        for m in fs.entries():
            if m.kind == "file" and m.info.get("crc32") is not None:
                assert zlib.crc32(fs.open(m).read()) == m.info["crc32"], (name, m.path)
    assert any("solid" in s for s in seen) and any("LZMA" in s and "BCJ" in s for s in seen)
    with pytest.raises(ArchiveError, match="file list is encrypted"):
        open_archive(open(HERE / "encrypted-names.7z", "rb"))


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
    # a zip cut short: the end record is gone
    with pytest.raises(ArchiveError, match="central directory"):
        open_archive(io.BytesIO((HERE / "basic.zip").read_bytes()[:-30]), "zip")
    # a gzip stream cut short: reading says so
    fs = open_archive(io.BytesIO((HERE / "notes.txt.gz").read_bytes()[:-500]))
    with pytest.raises(ArchiveError):
        fs.entries()


def test_decompressed_keeps_zlib_states(tmp_path):
    rnd = random.Random(5)
    data = bytes(rnd.getrandbits(8) for _ in range(1 << 16)) * ((3 * CHECKPOINT) // (1 << 16) + 1)
    packed = tmp_path / "big.gz"
    packed.write_bytes(gzip.compress(data, compresslevel=1, mtime=0))
    stream = Decompressed(open(packed, "rb"), 0, None, gzip_member, multi="gzip")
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


@pytest.mark.skipif(not shutil.which("hdiutil"), reason="needs hdiutil to build a FAT image holding a zip")
def test_zip_inside_a_file_system(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    dmg = tmp_path / "fat.dmg"
    subprocess.run(["hdiutil", "create", "-quiet", "-size", "8m", "-fs", "MS-DOS FAT16", "-volname", "CASE",
                    "-layout", "NONE", "-type", "UDIF", str(dmg)], check=True)
    out = subprocess.run(["hdiutil", "attach", "-nobrowse", str(dmg)], check=True, capture_output=True, text=True)
    mount = [line.split("\t")[-1].strip() for line in out.stdout.splitlines() if "/Volumes/" in line][0]
    try:
        shutil.copy(HERE / "basic.zip", Path(mount) / "loot.zip")
    finally:
        subprocess.run(["hdiutil", "detach", "-quiet", mount], check=True)
    subprocess.run(["hdiutil", "convert", "-quiet", str(dmg), "-format", "UDTO", "-o", str(tmp_path / "fat")], check=True)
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
    assert member.size == len(body) and fs.open(member).read() == body
    # data in front (a self-extracting stub) moves every offset, the Zip64 record's too
    shifted = open_archive(io.BytesIO(_zip64(body, prefix=b"MZ" + bytes(510))))
    (member,) = shifted.members()
    assert shifted.shift == 512 and shifted.open(member).read() == body


def test_member_names_never_become_options(monkeypatch):
    from cdexp.archive import Member, external

    calls = []
    monkeypatch.setattr(external.subprocess, "run", lambda argv, **kw: calls.append(argv) or SystemExit)
    member = Member(stored="--options=x", kind="file", size=1, ref=1, info={"method": "test"})
    fs = open_archive(open(HERE / "basic.zip", "rb"))
    with pytest.raises(ArchiveError):
        external.extract(fs, member)
    assert not any("--options=x" in argv for argv in calls)


def _tampered(tmp_path, name: str, edit) -> Path:
    data = bytearray((HERE / name).read_bytes())
    edit(data)
    out = tmp_path / f"tampered-{name}"
    out.write_bytes(bytes(data))
    return out


def test_check_archive(tmp_path, capsys):
    for name in ("basic.zip", "solid.7z", "mszip.cab", "notes.txt.gz", "pax.tar.xz"):
        cli.main(["check-archive", str(HERE / name)])
        out = capsys.readouterr().out
        assert " 0 bad, 0 warning" in out, (name, out)
    for name in ("libarchive/rar5_win32.rar", "libarchive/cab_3.cab"):
        if name.endswith(".rar") and not EXTERNAL:
            continue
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
    floppy.write_bytes(gzip.decompress((HERE.parent / "floppy-1440.img.gz").read_bytes()))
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
    fs = open_archive(open(decoy, "rb"))
    assert fs.kind == "7z" and {m.path for m in fs.entries()} == set(MANIFEST["solid.7z"])
    # a program with no archive in it is not an archive
    plain = tmp_path / "plain.exe"
    plain.write_bytes(b"MZ" + bytes(5000) + b"7z\xbc\xaf\x27\x1c" + bytes(100))
    assert recognize(open(plain, "rb")) is None and not any(v.fs_type for v in volumes(LocalDisk(str(plain))))


def test_zstandard(capsys, monkeypatch):
    concat = open_archive(open(HERE / "concat.tar.zst", "rb"))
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
        open_archive(open(HERE / "notes.txt.zst", "rb")).entries()
