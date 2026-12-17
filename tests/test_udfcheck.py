"""`cdexp check-volume` on UDF (udfcheck.py): the anchors, both volume descriptor sequences, every descriptor's CRC,
and the logical volume integrity descriptor.

udf-streams-win11-{201,250}.vhd.xz are UDF 2.01 and 2.50 volumes Windows 11 formatted and wrote (test_optical.py):
closed, three anchors, and integrity counts that are the tree's. optical-udf.img is another writer's.
udf-history-rm3.img is a write-once disc's (one anchor, open: as an unfinalized disc is). Copies are then changed
one structure at a time, each descriptor's tag checksum and CRC made good again unless the CRC is what is tested.
"""

import gzip
import json
import lzma
import shutil
import struct
from pathlib import Path

import pytest

from cdexp import cli, udfcheck
from cdexp.disk import volumes
from cdexp.udfhistory import crc_itu

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="module")
def images(tmp_path_factory):
    folder = tmp_path_factory.mktemp("udfcheck")
    for name in ("udf-streams-win11-201.vhd", "udf-streams-win11-250.vhd"):
        with lzma.open(FIXTURES / f"{name}.xz") as src, open(folder / name, "wb") as dst:
            shutil.copyfileobj(src, dst)
    for name in ("optical-udf.img", "udf-history-rm3.img"):
        with gzip.open(FIXTURES / f"{name}.gz") as src, open(folder / name, "wb") as dst:
            shutil.copyfileobj(src, dst)
    return folder


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


def _volume(path: Path):
    return next(v for v in volumes(cli.open_any(str(path))) if v.fs_type == "udf")


def _check(path: Path):
    v = _volume(path)
    return udfcheck.check(v.fh, v.size)


def _seal(raw: bytearray) -> bytearray:
    """A descriptor's CRC and tag checksum made good for its contents (ECMA-167 3/7.2)."""
    length, = struct.unpack_from("<H", raw, 10)
    struct.pack_into("<H", raw, 8, crc_itu(bytes(raw[16:16 + length])))
    raw[4] = sum(raw[i] for i in range(16) if i != 4) & 0xFF
    return raw


class Copy:
    """A copy of a fixture whose volume's sectors can be read and rewritten."""

    def __init__(self, images, tmp_path, name):
        self.path = tmp_path / name
        shutil.copyfile(images / name, self.path)
        v = _volume(self.path)
        self.base = v.offset
        anchor = self.sector_of(v, 256)
        self.block = 2048 if anchor is None else anchor
        self.fh = open(self.path, "r+b")
        self.size = v.size

    @staticmethod
    def sector_of(v, number):
        for block in (2048, 512):
            v.fh.seek(number * block)
            raw = v.fh.read(16)
            if struct.unpack_from("<H", raw)[0] == 2 and struct.unpack_from("<I", raw, 12)[0] == number:
                return block
        return None

    def read(self, sector):
        self.fh.seek(self.base + sector * self.block)
        return bytearray(self.fh.read(self.block))

    def write(self, sector, raw):
        self.fh.seek(self.base + sector * self.block)
        self.fh.write(bytes(raw))

    def anchor(self):
        return struct.unpack_from("<IIII", self.read(256), 16)      # main len, at, reserve len, at

    def find(self, start, count, tag):
        for i in range(count):
            raw = self.read(start + i)
            if struct.unpack_from("<H", raw)[0] == tag:
                return start + i, raw
        raise AssertionError(tag)

    def lvid(self):
        main_len, main_at, _, _ = self.anchor()
        _, lvd = self.find(main_at, main_len // self.block, 6)
        length, at = struct.unpack_from("<II", lvd, 432)
        return self.find(at, max(1, length // self.block), 9)

    def close(self):
        self.fh.close()
        return self.path


@pytest.mark.parametrize("name", ["udf-streams-win11-201.vhd", "udf-streams-win11-250.vhd", "optical-udf.img"])
def test_written_volumes_are_clean(images, name):
    findings, coverage = _check(images / name)
    assert findings == [] and coverage["integrity"] == "closed"
    assert coverage["anchors"] == "sector 256, sector N-256, sector N"
    assert coverage["files and directories in the tree"] == coverage["the integrity descriptor's counts"]


def test_an_unfinalized_write_once_disc_gets_a_note(images):
    findings, coverage = _check(images / "udf-history-rm3.img")
    assert [(f["check"], f["severity"]) for f in findings] == [("anchor", "note")]
    assert coverage["integrity"] == "open"            # write-once: the VAT keeps the counts, so not reported


def test_the_command(env, images, capsys):
    cli.main(["check-volume", str(images / "udf-streams-win11-250.vhd"), "--json"])
    report = json.loads(capsys.readouterr().out)
    assert report["findings"] == [] and report["coverage"]["next unique ID"] == 22
    with pytest.raises(SystemExit, match="none of the NTFS and ReFS options"):
        cli.main(["check-volume", str(images / "optical-udf.img"), "--integrity"])


def test_the_reserve_copy_changed(images, tmp_path):
    c = Copy(images, tmp_path, "udf-streams-win11-201.vhd")
    _, _, reserve_len, reserve_at = c.anchor()
    at, lvd = c.find(reserve_at, reserve_len // c.block, 6)
    lvd[84 + 1:84 + 6] = b"EVIL!"                      # the logical volume identifier, in the reserve copy only
    c.write(at, _seal(lvd))
    findings, _ = _check(c.close())
    (changed,) = [f for f in findings if f["check"] == "descriptor"]
    assert "copies of the logical volume descriptor differ, first at byte 85" in changed["detail"]


def test_a_descriptor_that_fails_its_crc(images, tmp_path):
    c = Copy(images, tmp_path, "udf-streams-win11-201.vhd")
    main_len, main_at, _, _ = c.anchor()
    at, pvd = c.find(main_at, main_len // c.block, 1)
    pvd[30] ^= 0xFF                                    # not sealed again
    c.write(at, pvd)
    findings, _ = _check(c.close())
    assert any("main sequence's primary volume descriptor" in f["detail"] and "fails its CRC" in f["detail"]
               for f in findings)


def test_missing_anchors(images, tmp_path):
    c = Copy(images, tmp_path, "optical-udf.img")
    last = c.size // c.block - 1
    c.write(last, bytes(c.block))
    c.write(last - 256, bytes(c.block))
    findings, coverage = _check(c.close())
    assert coverage["anchors"] == "sector 256" and any("missing at N-256, N" in f["detail"] for f in findings)


def test_the_integrity_descriptor_against_the_volume(images, tmp_path):
    c = Copy(images, tmp_path, "udf-streams-win11-201.vhd")
    at, lvid = c.lvid()
    struct.pack_into("<Q", lvid, 40, 5)                  # next unique ID below the files'
    struct.pack_into("<I", lvid, 80, 7)                  # partition 0's free blocks
    c.write(at, _seal(lvid))
    findings, _ = _check(c.close())
    details = " | ".join(f["detail"] for f in findings if f["severity"] == "inconsistent")
    assert "at or past the integrity descriptor's next unique ID (5)" in details
    assert "says partition 8192 has 7 free blocks; its space bitmap has 127665" in details


def test_an_open_integrity_descriptor(images, tmp_path):
    c = Copy(images, tmp_path, "udf-streams-win11-201.vhd")
    at, lvid = c.lvid()
    struct.pack_into("<I", lvid, 28, 0)
    c.write(at, _seal(lvid))
    findings, coverage = _check(c.close())
    assert coverage["integrity"] == "open"
    assert [f["severity"] for f in findings] == ["note"] and "was not closed" in findings[0]["detail"]


def test_the_files_own_unique_ids_are_compared_with_the_next_unique_id(images, tmp_path):
    """The engineering review's D-511 (2026-12-15): the check compared the highest entry number (its place in the
    listing, 1, 2, 3 ...) with the integrity descriptor's next unique ID, a counter of IDs, so it almost never fired.
    The files' File Entry unique IDs are compared: a next unique ID above the entry count but not above every file's
    own ID is inconsistent."""
    from cdexp import udf

    fs = udf.UdfFS(_volume(images / "udf-streams-win11-201.vhd").fh)
    live = [e for e in fs.entries() if not e.deleted]
    highest = max(e.unique_id for e in live)
    assert highest > len(live), (highest, len(live))           # the fixture can tell the two apart
    c = Copy(images, tmp_path, "udf-streams-win11-201.vhd")
    at, lvid = c.lvid()
    struct.pack_into("<Q", lvid, 40, highest)                  # above the count, at the highest file's ID
    c.write(at, _seal(lvid))
    findings, _ = _check(c.close())
    assert any(f"a file's unique ID ({highest}) is at or past" in f["detail"] for f in findings), findings
