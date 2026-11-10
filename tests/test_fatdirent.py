"""FAT directory entries decoded from raw bytes (cdexp/fatdirent.py; `read --fat-entries`, GET /bytes?decode=fat): the
MCP server's eval round 7, carving. Checked against cdexp's own index of the macOS-written FAT32 fixture."""

import gzip
import json
import struct
from pathlib import Path

import pytest

from cdexp import cli, fatdeleted, fatdirent
from cdexp.blob import LocalDisk
from cdexp.disk import get_volume
from test_gui import env, server  # noqa: F401 (fixtures)

FIX = Path(__file__).parent / "fixtures"


@pytest.fixture
def image(tmp_path):
    path = tmp_path / "fat32.img"
    path.write_bytes(gzip.decompress((FIX / "fat32-test.img.gz").read_bytes()))
    return path


def _root(image):
    disk = LocalDisk(str(image))
    fs = get_volume(disk, "0").fs
    return fatdeleted.cluster_offset(fs, fs.root.cluster), fs.cluster_size


def test_the_root_reads_as_the_index_lists_it(env, image, capsys):
    at, size = _root(image)
    cli.main(["read", str(image), "-v", "0", str(at), str(size), "--fat-entries", "--json"])
    out, err = capsys.readouterr()
    rows = [json.loads(line) for line in out.splitlines()]
    named = {(r.get("long_name") or r["short_name"], r["state"]) for r in rows if r.get("kind") in ("file", "directory")}
    cli.main(["ls", str(image), "/"])
    listed = set(capsys.readouterr().out.split())
    # every entry ls lists is decoded, live or deleted, with the same name (the long one where it has one)
    assert {"Windows/", "._zeros", "?eros", "?WINDO~3", "big.bin"} == listed
    assert {("Windows", "live"), ("._zeros", "deleted"), ("?eros", "deleted"), ("?WINDO~3", "deleted"),
            ("big.bin", "live")} <= named
    label = next(r for r in rows if r.get("kind") == "volume label")
    assert label["short_name"] == "TEST" and label["plausible"]
    big = next(r for r in rows if r.get("short_name") == "big.bin")     # lower case by NT's case bits: no long name
    assert big["size"] == 3145851 and big["first_cluster"] == 38 and big["plausible"] and big["long_name"] is None
    assert rows[-1]["state"] == "empty" and "wall clock" in err


def test_dot_entries_and_a_subdirectory(env, image, capsys):
    disk = LocalDisk(str(image))
    fs = get_volume(disk, "0").fs
    at = fatdeleted.cluster_offset(fs, 3)                        # /Windows (its first cluster, as ls -l shows)
    rows = fatdirent.decode(_read(image, fs, at), at)
    dots = [r for r in rows if r.get("short_name") in (".", "..")]
    assert [d["first_cluster"] for d in dots] == [3, 0] and all(d["plausible"] for d in dots)
    assert any(r.get("long_name") == "System32" and r["kind"] == "directory" for r in rows)


def _read(image, fs, at):
    disk = LocalDisk(str(image))
    volume = get_volume(disk, "0")
    volume.fh.seek(at)
    return volume.fh.read(fs.cluster_size)


def _slot(name11: bytes, attributes=0x20, cluster=5, size=10, date=(46 << 9) | (10 << 5) | 30, time=0x6000):
    slot = bytearray(32)
    slot[:11] = name11
    slot[11] = attributes
    struct.pack_into("<HHH", slot, 14, time, date, date)        # created time and date, accessed date
    struct.pack_into("<HHHHI", slot, 20, cluster >> 16, time, date, cluster & 0xFFFF, size)
    return bytes(slot)


def _long(text: str, checksum: int, sequence=0x41) -> bytes:
    units = (text.encode("utf-16-le") + b"\x00\x00").ljust(26, b"\xff")
    slot = bytearray(32)
    slot[0], slot[11], slot[13] = sequence, 0x0F, checksum
    slot[1:11], slot[14:26], slot[28:32] = units[:10], units[10:22], units[22:26]
    return bytes(slot)


def test_carved_slots_implausible_ones_shown_and_orphan_long_names(tmp_path):
    good = _slot(b"REPORT  TXT")
    deleted = b"\xe5" + _slot(b"XOTES   TXT")[1:]
    stray = _long("orphan name", 0x99)                            # no 8.3 entry has this checksum
    bad = _slot(b"BAD\x01NAMETXT", attributes=0xE0, date=(46 << 9) | (13 << 5) | 1)
    data = (_long("Report.txt", fatdeleted.short_checksum(b"REPORT  TXT")) + good
            + _long("notes.txt", fatdeleted.short_checksum(b"NOTES   TXT"), sequence=0xE5) + deleted
            + stray + bytes(64) + bad + b"\x01\x02\x03")
    rows = fatdirent.decode(data, 4096)
    report, notes, orphan, empty, implausible, partial = rows
    assert report["long_name"] == "Report.txt" and report["offset"] == 4096 + 32 and report["plausible"]
    assert report["modified"] == "2026-10-30T12:00:00" and report["first_cluster"] == 5 and report["size"] == 10
    # deleted: its lost first character back from the long name, checked by the checksum
    assert notes["state"] == "deleted" and notes["short_name"] == "NOTES.TXT" and notes["long_name"] == "notes.txt"
    assert notes["first_char"] == "from the long name, checked by its checksum"
    assert orphan["state"] == "long name only" and orphan["long_name"] == "orphan name"
    assert empty == {"offset": 4096 + 160, "state": "empty", "slots": 2}
    assert implausible["plausible"] is False and "0x01" in implausible["implausible"] and \
        "0xc0" in implausible["implausible"] and "no date" in implausible["implausible"]   # shown, not dropped
    assert partial["state"] == "partial" and "3 byte(s)" in partial["note"]
    assert any("IMPLAUSIBLE" in line for line in fatdirent.as_text(rows))
    with pytest.raises(fatdirent.FatEntryError, match="in pieces"):
        fatdirent.decode(bytes(fatdirent.MAX_BYTES + 32))


def test_the_api_decodes_on_request(server, image):
    at, _ = _root(image)
    server.json("POST", "/api/disks", {"name": "f", "url": str(image)}, expect=201)
    got = server.json("GET", f"/api/disks/f/bytes?volume=0&offset={at}&length=512&decode=fat")
    assert any(r.get("short_name") == "big.bin" for r in got["fat_entries"]) and got["base64"]
    assert "fat_entries" not in server.json("GET", f"/api/disks/f/bytes?volume=0&offset={at}&length=512")
    server.json("GET", f"/api/disks/f/bytes?volume=0&offset={at}&length=512&decode=ntfs", expect=400)
    assert "fat-entries" in server.json("GET", "/api/info")["features"]


def test_a_name_with_terminal_controls_is_escaped_in_both_outputs(env, tmp_path, capsys):
    """The commit security review of ce6b45b: --json had kept non-ASCII as is, so a long name holding U+009B (CSI, a
    C1 control json.dumps does not escape) reached the terminal raw."""
    name11 = b"EVIL    TXT"
    image = tmp_path / "carved.bin"
    image.write_bytes(_long("a\u009b2Jb", fatdeleted.short_checksum(name11)) + _slot(name11) + bytes(448))
    for extra in (["--json"], []):
        cli.main(["read", str(image), "0", "512", "--fat-entries", *extra])
        out = capsys.readouterr().out
        assert "\x9b" not in out and "\x1b" not in out
    cli.main(["read", str(image), "0", "512", "--fat-entries", "--json"])
    assert json.loads(capsys.readouterr().out.splitlines()[0])["long_name"] == "a\u009b2Jb"


def test_a_volume_label_is_shown_whole_with_no_dot():
    """The cdexp MCP server's round r1109: the Data Leakage removable disk's label read "IAMAN $_@" in volume_info and
    "IAMAN $_.@" here, a dot put between its 8th and 9th characters as in a file's 8.3 name. A label has no extension;
    the case bits of a file's name do not apply to it either."""
    rows = fatdirent.decode(_slot(b"IAMAN $_@  ", attributes=0x08, cluster=0, size=0)
                            + _slot(b"SHORT   TXT", attributes=0x08, cluster=0, size=0), 0)
    labels = [r["short_name"] for r in rows if r.get("kind") == "volume label"]
    assert labels == ["IAMAN $_@", "SHORT   TXT"]
    files = fatdirent.decode(_slot(b"README  TXT"), 0)
    assert files[0]["short_name"] == "README.TXT"
