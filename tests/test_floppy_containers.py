"""Floppy container formats (cdexp/floppy.py): ImageDisk, Teledisk (with advanced compression) and DOS 1.x floppies.

Fixtures from tests/fixtures/make-floppy-containers.py (floppies.json: the SHA-256 of each image's sectors): the
ImageDisk and plain Teledisk files are written by libdsk, an implementation independent of ours; the compressed
Teledisk file is checked against libdsk's reader when it is made.
"""

import argparse
import hashlib
import io
import json
import struct
from pathlib import Path
from urllib.parse import unquote

import pytest

from cdexp import cli, files, index, neverread
from cdexp.disk import get_volume
from cdexp.floppy import FloppyError, _td_crc, lzhuf_decode, read_imd, read_msa, read_td0

from test_gui import env, server, vol_url  # noqa: F401 (fixtures)

HERE = Path(__file__).parent / "fixtures" / "floppies"
MANIFEST = json.loads((HERE / "floppies.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("name", ["f720.imd", "f1440.imd", "f720.td0", "f720-lzhuf.td0", "f720-marked.imd"])
def test_sectors_match(name):
    data = (HERE / name).read_bytes()
    image, what = (read_imd if name.endswith(".imd") else read_td0)(data)
    assert hashlib.sha256(image).hexdigest() == MANIFEST[name], name
    assert "80 cylinders, 2 heads" in what
    if name == "f720-marked.imd":
        assert "1 sector(s) not in the image, read as zeros; 1 marked deleted; 1 recorded with data errors" in what
    if name == "f720-lzhuf.td0":
        assert "advanced compression" in what


def test_cli_reads_inside_containers(capsys):
    for name in ("f720.imd", "f720-lzhuf.td0"):
        cli.main(["info", str(HERE / name)])
        out = capsys.readouterr().out
        assert ("ImageDisk image" in out or "Teledisk image" in out) and "fat" in out
        cli.main(["cat", str(HERE / name), "/README.TXT"])
        assert capsys.readouterr().out == "hello from a floppy\r\n"


def _sectors(data: bytes):
    """(cylinder, head, sector number, where its record begins, its size) of an ImageDisk file of plain tracks."""
    pos = data.index(b"\x1a") + 1
    while pos < len(data):
        _, cylinder, head, count, code = data[pos:pos + 5]
        numbers, pos = data[pos + 5:pos + 5 + count], pos + 5 + count
        for number in numbers:
            yield cylinder, head, number, pos, 128 << code
            pos += 1 + ((128 << code) if data[pos] & 1 else 1)


@pytest.mark.parametrize("lost", [True, False])
def test_a_file_on_a_sector_the_container_lacks_says_so(tmp_path, lost):
    """It is zeros there, and was hashed and exported like any other file."""
    data = (HERE / "f720.imd").read_bytes()
    plain, _ = read_imd(data)
    at = plain.index(b"hello from a floppy")
    assert at % 512 == 0
    cylinder, side, number = at // 9216, at // 4608 % 2, at // 512 % 9 + 1
    where, size = next((p, n) for c, h, s, p, n in _sectors(data) if (c, h, s) == (cylinder, side, number))
    held = 1 + (size if data[where] & 1 else 1)
    path = tmp_path / "worn.imd"
    path.write_bytes(data[:where] + b"\0" + data[where + held:] if lost else data)
    session = cli.Session(argparse.Namespace(disk=str(path), volume="auto"))
    try:
        row, = session.index.lookup_all("/README.TXT")
        gap = neverread.of_file(session.volume, session.disk, row)
        if not lost:
            assert gap is None and neverread.recorded(session.disk) is not None
            assert neverread.hash_of(session.volume, session.disk, row)
            return
        assert (gap.bytes, gap.of, list(gap.spots)) == (21, 21, [(0, at, 21)])
        with pytest.raises(files.NeverRead, match="21 of its 21 bytes"):
            neverread.hash_of(session.volume, session.disk, row)
        assert session.disk.unread_sectors(0, session.disk.size) == [(at // 512, 1)]
        assert not session.disk.unread_sectors(0, at)
        look = neverread.Look(session.volume, session.disk, row, before_recall=True)      # its place not asked for
        session.disk.seek(at)
        look.during(lambda: session.disk.read(100))
        assert look.gap.watched and look.gap.bytes == 100
    finally:
        session.close()


def with_a_data_error(path) -> int:
    """Write f720.imd there with README.TXT's sector recorded as read with a data error (tests/gui/sweep.py uses it too).
    Where the file begins on the disk is returned."""
    data = (HERE / "f720.imd").read_bytes()
    at = read_imd(data)[0].index(b"hello from a floppy")
    cylinder, side, number = at // 9216, at // 4608 % 2, at // 512 % 9 + 1
    where = next(p for c, h, s, p, _ in _sectors(data) if (c, h, s) == (cylinder, side, number))
    worn = bytearray(data)
    worn[where] += 4                    # 1 or 2, normal or one byte repeated; 5 or 6, the same read with an error
    path.write_bytes(worn)
    return at


@pytest.mark.parametrize("file", ["/README.TXT", "/DOCS"])
def test_a_file_on_a_sector_read_with_a_data_error_says_so(tmp_path, file, capsys, env, server):  # noqa: F811
    """Only the disk's description counted them. The bytes may be right: it is hashed, and nothing else is said to be so."""
    path = tmp_path / "worn.imd"
    at = with_a_data_error(path)
    said = (f"21 of its 21 bytes lie on sectors recorded with a data error (their checksum was wrong), so may not be what was "
            f"written: disk bytes {at}-{at + 20}")
    session = cli.Session(argparse.Namespace(disk=str(path), volume="auto"))
    try:
        assert session.disk.image == read_imd((HERE / "f720.imd").read_bytes())[0] and neverread.recorded(session.disk) is not None
        row, = session.index.lookup_all(file)
        if file != "/README.TXT":
            assert files.data_errors_said(session.volume, row) == ""
            others = [r for r in session.index.db.execute("SELECT * FROM entries WHERE kind = 'file'") if r["path"] != "/README.TXT"]
            assert others and not any(files.data_errors_said(session.volume, r) for r in others)
            return
        assert files.data_errors_said(session.volume, row) == files.damage_passed_said(session.volume, row) == said
        assert neverread.hash_of(session.volume, session.disk, row) == hashlib.sha256(b"hello from a floppy\r\n").hexdigest()
        assert said in files.extract(session.volume, session.disk, row, io.BytesIO())["notes"]
    finally:
        session.close()
    cli.main(["cat", str(path), file])
    out = capsys.readouterr()
    assert out.out == "hello from a floppy\r\n" and said in out.err
    cli.main(["stat", str(path), file])
    assert said in " ".join(capsys.readouterr().out.split())
    server.json("POST", "/api/disks", {"name": "worn", "url": str(path)}, expect=201)
    assert server.json("GET", vol_url("worn", "0", "entry", path=file))["entry_note"] == said     # (cat built its index)
    answer, body = server.request("GET", vol_url("worn", "0", "view", path=file))
    assert answer.status == 200 and body == b"hello from a floppy\r\n"
    assert unquote(answer.getheader("X-Cdexp-Data-Errors")) == said


def test_which_sectors_teledisk_read_with_a_data_error_is_known():
    head = b"TD\0\0" + bytes([21, 0, 0, 0, 0, 1])
    body = bytes([2, 0, 0, 0])
    for number, flags in ((1, 0), (2, 2)):
        body += bytes([0, 0, number, 2, flags, 0]) + struct.pack("<HB", 513, 0) + b"x" * 512
    lost, errors = [], []
    read_td0(head + struct.pack("<H", _td_crc(head)) + body + b"\xff", lost, errors)
    assert (lost, errors) == ([], [(512, 512)])


def test_what_teledisk_and_msa_images_lack_is_known():
    held = bytes([1, 0, 0, 0, 0, 0, 1, 2, 0, 0]) + struct.pack("<HB", 513, 0) + b"x" * 512
    skipped, unread = bytes([0, 0, 2, 2, 0x10, 0]), bytes([0, 0, 3, 0, 0x20, 0])     # free as DOS said; no data
    head = b"TD\0\0" + bytes([21, 0, 0, 0, 0, 1])
    lost = []
    image, _ = read_td0(head + struct.pack("<H", _td_crc(head)) + bytes([3]) + held[1:] + skipped + unread + b"\xff", lost)
    assert image == b"x" * 512 + bytes(1024) and lost == [(512, 512), (1024, 512)]
    lost, track = [], b"y" * 512
    image, _ = read_msa(struct.pack(">HHHHH", 0x0E0F, 1, 0, 2, 2) + struct.pack(">H", 512) + track, lost)
    assert image == bytes(1024) + track and lost == [(0, 1024)]
    lost = []
    read_msa(struct.pack(">HHHHH", 0x0E0F, 1, 0, 0, 0) + struct.pack(">H", 512) + track, lost)
    assert lost == []


def test_dos1_floppy_without_a_parameter_block(tmp_path, capsys):
    cli.main(["info", str(HERE / "dos1-160k.img")])
    assert "DOS 1.x floppy: no BIOS parameter block" in capsys.readouterr().out
    disk = cli.open_any(str(HERE / "dos1-160k.img"))
    volume = get_volume(disk, "0")
    db = tmp_path / "dos1.db"
    index.build_index(volume, disk, db, log=lambda *_: None)
    idx = index.open_index(db)
    for path, digest in MANIFEST["dos1-160k.img"].items():
        out = io.BytesIO()
        files.extract(volume, disk, idx.lookup(path), out)
        assert hashlib.sha256(out.getvalue()).hexdigest() == digest, path


def test_over_http(range_server, tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    url = range_server(HERE / "f720-lzhuf.td0")
    disk = cli.open_any(url)
    assert "Teledisk image" in disk.describe()
    assert get_volume(disk, "0").fs_type == "fat"


def test_damaged_and_unsupported():
    data = (HERE / "f720.imd").read_bytes()
    with pytest.raises(FloppyError, match="cut short"):
        read_imd(data[:5000])
    td = bytearray((HERE / "f720-lzhuf.td0").read_bytes())
    td[4] = 15   # a 1.x version byte: the data is then read as 1.x LZW, which LZHUF data is not
    struct.pack_into("<H", td, 10, _td_crc(bytes(td[:10])))
    with pytest.raises(FloppyError, match="Teledisk 1.x compressed data"):
        read_td0(bytes(td))
    td[10] ^= 0xFF   # a header that fails its CRC is not taken for Teledisk
    with pytest.raises(FloppyError, match="not a Teledisk image"):
        read_td0(bytes(td))


def test_lzhuf_matches_and_literals():
    plain = (HERE / "f720.td0").read_bytes()[12:]
    assert lzhuf_decode((HERE / "f720-lzhuf.td0").read_bytes()[12:])[:len(plain)] == plain


def test_gui_browses_an_imagedisk_file(env, server):  # noqa: F811
    server.json("POST", "/api/disks", {"name": "imd", "url": str(HERE / "f1440.imd")}, expect=201)
    info = server.json("GET", "/api/disks/imd")
    assert info["image"].startswith("ImageDisk image") and info["volumes"][0]["fs_type"] == "fat"
    job = server.json("POST", "/api/disks/imd/volumes/0/index", {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    names = {row["name"] for row in server.json("GET", vol_url("imd", "0", "ls", path="/"))}
    assert {"README.TXT", "DOCS"} <= names


def test_hostile_containers_are_bounded_and_escaped():
    # an ImageDisk header line with a terminal escape: shown escaped
    data = (HERE / "f720.imd").read_bytes()
    _, what = read_imd(b"IMD \x1b[2Jevil" + data[data.index(b":"):])
    assert "\x1b" not in what and "\\x1b[2Jevil" in what
    # a track declaring 255 sectors of 64 KiB each, many times: refused before memory is spent
    track = bytes([0, 0, 0, 255, 0xFF]) + bytes(range(255)) + struct.pack("<255H", *([65535] * 255)) + b"\x02\x00" * 255
    tracks = b"".join(bytes([0, c]) + track[2:] for c in range(10))
    with pytest.raises(FloppyError, match="not a floppy"):
        read_imd(b"IMD 1.18: test\r\n\x1a" + tracks)


def test_images_made_by_teledisk():
    """Teledisk 1.05 and 2.15's own files (tests/fixtures/floppies/teledisk-real): 1.x LZW and 2.x LZHUF decode to
    exactly the uncompressed images the same programs wrote, and all four hold the same disk."""
    real = HERE / "teledisk-real"
    images = {}
    for name in ("td105.adv.td0", "td105.norm.td0", "td215.adv.td0", "td215.norm.td0"):
        images[name], what = read_td0((real / name).read_bytes())
        assert "41 cylinders, 2 heads, 9 sectors of 512 bytes" in what
        assert ("format 1.1" if name.startswith("td105") else "format 2.1") in what
    assert len(set(images.values())) == 1
    from cdexp.floppy import lzw1x_decode
    assert lzw1x_decode((real / "td105.adv.td0").read_bytes()[12:]) == (real / "td105.norm.td0").read_bytes()[12:]


def test_old_advanced_compression_is_linear():
    """A large stream of 12-bit codes decodes in linear time (no whole-input integer shifts)."""

    from cdexp.floppy import lzw1x_decode

    bits = bytearray()
    for _ in range(200):
        bits += (3 * 4096).to_bytes(2, "little")   # 4096 literal codes; 12-bit codes pack 2 per 3 bytes
        for k in range(0, 4096, 2):
            a, b = k % 256, (k + 1) % 256
            bits += bytes((a & 0xFF, (a >> 8) | ((b & 0xF) << 4), b >> 4))
    # what is taken from the input is counted, not the seconds: the whole of it made into one number and shifted for
    # every code runs for hours, and a bound on the time looked at after the call never gets to fail
    class Padded(bytes):
        taken = 0

        def __getitem__(self, at):
            assert isinstance(at, int), "a slice of the input is taken"
            Padded.taken += 1
            return super().__getitem__(at)

        def __bytes__(self):
            raise AssertionError("the whole input is taken as one number")

    class Input(bytes):
        def __add__(self, more):
            return Padded(bytes.__add__(self, more))

    assert len(lzw1x_decode(Input(bytes(bits)))) == 200 * 4096
    assert 0 < Padded.taken <= 3 * len(bits)                      # three bytes a code, at the most
