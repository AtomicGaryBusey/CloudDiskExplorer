"""cdexp/gptcheck.py: a GPT whose primary copy is damaged or gone is read from its backup, and said to be. The tables are
made here, each part damaged in turn; the partitions expected are those of the undamaged one (mmls agrees with them on
the undamaged table, and reads the backup too when the primary is gone)."""

import gzip
import struct
import uuid
import zlib
from pathlib import Path

import pytest

from cdexp import disk, gptcheck, parttable
from cdexp.blob import LocalDisk

FIXTURES = Path(__file__).parent / "fixtures"
LINUX = uuid.UUID("0fc63daf-8483-4772-8e79-3d69d8477de4").bytes_le
SECTORS = 6000
PARTS = [(0, 100, 899, "one"), (1, 900, 2999, "two"), (5, 3000, 5000, "after a gap")]


def _mbr_entry(kind, first, count):
    return struct.pack("<B3xB3xII", 0, kind, first, count)


def _gpt(sector=512, sectors=SECTORS, parts=PARTS, mbr=None, slots=128) -> bytearray:
    image = bytearray(sectors * sector)
    image[446:462] = mbr or _mbr_entry(0xEE, 1, sectors - 1)
    image[510:512] = b"\x55\xaa"
    entries = bytearray(slots * 128)
    for slot, first, last, name in parts:
        entries[slot * 128:slot * 128 + 128] = LINUX + uuid.UUID(int=slot + 1).bytes_le + struct.pack(
            "<QQQ", first, last, 0) + name.encode("utf-16-le").ljust(72, b"\0")
    blocks = -(-len(entries) // sector)
    for here, other, at in ((1, sectors - 1, 2), (sectors - 1, 1, sectors - 1 - blocks)):
        header = bytearray(struct.pack("<8sIIIIQQQQ16sQIII", b"EFI PART", 0x10000, 92, 0, 0, here, other, 2 + blocks,
                                       sectors - 2 - blocks, bytes(16), at, slots, 128, zlib.crc32(entries)))
        header[16:20] = struct.pack("<I", zlib.crc32(header))
        image[here * sector:here * sector + 92] = header
        image[at * sector:at * sector + len(entries)] = entries
    return image


def _open(tmp_path, image) -> LocalDisk:
    path = tmp_path / "disk.img"
    path.write_bytes(image)
    return LocalDisk(str(path))


def _volumes(tmp_path, image) -> list:
    opened = _open(tmp_path, image)
    try:
        return [(v.label, v.offset, v.size, v.description) for v in disk.volumes(opened, detect=False)]
    finally:
        opened.close()


def _table(tmp_path, image) -> dict:
    opened = _open(tmp_path, image)
    try:
        return parttable.read(opened)
    finally:
        opened.close()


def _damage(name, image, sector):
    if name == "header gone":
        image[sector:sector + 512] = bytes(512)
    elif name == "header bit":
        image[sector + 40] ^= 1
    elif name == "entry bit":
        image[2 * sector + 33] ^= 2
    elif name == "entries gone":
        image[2 * sector:2 * sector + 4096] = bytes(4096)
    elif name == "entries elsewhere":
        image[sector + 72:sector + 80] = struct.pack("<Q", 4000)
    elif name == "all gone":
        image[:3 * sector] = bytes(3 * sector)


@pytest.mark.parametrize("sector", [512, 4096])
@pytest.mark.parametrize("name", ["header gone", "header bit", "entry bit", "entries gone", "entries elsewhere",
                                  "all gone"])
def test_a_damaged_primary_is_read_from_the_backup_and_said(tmp_path, name, sector):
    whole = _gpt(sector)
    want = [(str(n), first * sector, (last - first + 1) * sector) for n, (_, first, last, _) in enumerate(PARTS)]
    good = _volumes(tmp_path, whole)
    assert [v[:3] for v in good] == want and "backup" not in good[0][3]
    _damage(name, whole, sector)
    found = _volumes(tmp_path, whole)
    assert [v[:3] for v in found] == want
    assert f"read from the backup GPT at byte {(SECTORS - 1) * sector}" in found[0][3]
    table = _table(tmp_path, whole)
    backup = [e for e in table["entries"] if e["in"] == "GPT backup"]
    assert table["scheme"] == "gpt" and [(e["start"], e["size"]) for e in backup] == [w[1:] for w in want]
    assert "the primary GPT is damaged" in " ".join(table["notes"])


def test_an_entry_only_in_the_damaged_primary_is_said(tmp_path):
    image = _gpt()
    image[1024 + 33] ^= 2                          # partition one starts 512 sectors later in the primary alone
    assert "the primary, as it is written, lists others, which are not in the backup: 313344+147456" in \
        _volumes(tmp_path, image)[0][3]
    written = [e["start"] for e in _table(tmp_path, image)["entries"] if e["in"] == "GPT"]
    assert written == [313344, 900 * 512, 3000 * 512]


def test_both_copies_damaged_are_read_as_written_and_said(tmp_path):
    image = _gpt()
    image[512 + 40] ^= 1
    image[-512:] = bytes(512)
    found = _volumes(tmp_path, image)
    assert [v[1] for v in found] == [100 * 512, 900 * 512, 3000 * 512]
    assert "its header fails its CRC-32) and no backup GPT passes its checks: read as it is written" in found[0][3]
    assert "no backup GPT passes its checks" in " ".join(_table(tmp_path, image)["notes"])


def test_a_gpt_whose_sector_0_alone_is_gone_is_read(tmp_path):
    image = _gpt()
    image[:512] = bytes(512)
    found = _volumes(tmp_path, image)
    assert [v[1] for v in found] == [100 * 512, 900 * 512, 3000 * 512]
    assert "sector 0 holds no partition table: read from a GPT at byte 512" in found[0][3]


def test_a_backup_from_an_earlier_partitioning_does_not_replace_what_is_there(tmp_path):
    """An MBR with no protective entry is the disk's table, and a file system on the whole disk is what the disk holds:
    a GPT left at the end of either is stale. The second is said."""
    image = _gpt(mbr=_mbr_entry(0x83, 63, 1000))
    image[512:3 * 512] = bytes(1024)
    assert [v[1:3] for v in _volumes(tmp_path, image)] == [(63 * 512, 1000 * 512)]
    assert _table(tmp_path, image)["scheme"] == "mbr"
    image = _gpt()
    fat = gzip.open(FIXTURES / "floppy-1440.img.gz").read()
    image[:len(fat)] = fat
    (whole,) = _volumes(tmp_path, image)
    assert whole[:3] == ("0", 0, len(image))
    assert "lists 3 partitions, and this is fat on the whole disk: most likely an earlier partitioning" in whole[3]


def test_a_hybrid_mbrs_own_partitions_keep_their_place(tmp_path):
    image = _gpt()
    image[462:478] = _mbr_entry(0x0C, 5100, 200)
    good = [v[:3] for v in _volumes(tmp_path, image)]
    assert len(good) == 4
    image[512:1024] = bytes(512)
    assert [v[:3] for v in _volumes(tmp_path, image)] == good


def test_a_disk_copied_onto_a_larger_one_has_its_backup_where_the_primary_says(tmp_path):
    image = _gpt() + bytes(1 << 20)
    image[1024 + 33] ^= 2
    assert _volumes(tmp_path, image)[0][1] == 100 * 512


def test_a_backup_is_trusted_only_whole(tmp_path):
    for at in (40, 24, 88):                        # its own LBA range, its place, its entries' CRC
        image = _gpt()
        image[512:1024] = bytes(512)
        image[-512 + at] ^= 1
        opened = _open(tmp_path, image)
        assert gptcheck.check(opened).backup is None
        opened.close()


def test_check_disk_names_a_damaged_gpt_and_a_4kn_one(tmp_path):
    """check-disk took a GPT's place from byte 512 alone: with the primary gone, or in 4096-byte sectors, it called the
    copy in use "most likely stale", or its entries unexplained."""
    from cdexp import diskcheck

    for sector, damaged in ((512, True), (4096, False), (4096, True)):
        image = _gpt(sector)
        if damaged:
            image[sector:sector + 512] = bytes(512)
        opened = _open(tmp_path, image)
        report = diskcheck.survey(opened)
        opened.close()
        kinds = {r.kind for r in report["regions"]}
        assert "backup GPT entries and header" in kinds and not report["unexplained"], (sector, damaged)
        assert not any("stale" in kind for kind in kinds)
        assert any("damaged: no GPT header is at LBA 1" in kind for kind in kinds) == damaged
