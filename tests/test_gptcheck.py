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
    opened = _open(tmp_path, image)
    assert gptcheck.check(opened).backup is None
    opened.close()
    image = _gpt()
    fat = gzip.open(FIXTURES / "floppy-1440.img.gz").read()
    image[:len(fat)] = fat
    (whole,) = _volumes(tmp_path, image)
    assert whole[:3] == ("0", 0, len(image))
    assert "a GPT lists 3 partitions, and this is fat on the whole disk: most likely an earlier partitioning; the " \
        "primary GPT is damaged (no GPT header is at LBA 1): read from the backup GPT at byte 3071488" in whole[3]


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


def _sign(image, header, entries_at=None):
    """Make a header's checksums again, as anyone who edits the table can."""
    count, size = struct.unpack_from("<II", image, header + 80)
    if entries_at is not None:
        struct.pack_into("<I", image, header + 88, zlib.crc32(image[entries_at:entries_at + count * size]))
    struct.pack_into("<I", image, header + 16, 0)
    struct.pack_into("<I", image, header + 16, zlib.crc32(image[header:header + 92]))


@pytest.mark.parametrize("field,value", [(84, 0), (84, 64), (84, 200), (80, 0), (80, 1 << 30), (72, 1 << 60)])
@pytest.mark.parametrize("signed", [False, True])
def test_an_impossible_primary_array_never_costs_the_backups_partitions(tmp_path, field, value, signed):
    image = _gpt()
    want = [v[:3] for v in _volumes(tmp_path, image)]
    struct.pack_into("<Q" if field == 72 else "<I", image, 512 + field, value)
    if signed:
        _sign(image, 512)
    found = _volumes(tmp_path, image)
    assert [v[:3] for v in found] == want and "read from the backup GPT" in found[0][3]
    assert "are not an array this disk can hold" in found[0][3]


@pytest.mark.parametrize("whole", [False, True])
def test_with_sector_0_gone_too_the_primarys_fault_and_its_own_entries_are_said(tmp_path, whole):
    image = _gpt()
    image[1024 + 33] ^= 2
    image[:512] = bytes(512)
    if whole:                                       # a file system on the whole disk: a swap area, clear of the GPT
        image[4086:4096] = b"SWAPSPACE2"
    found = _volumes(tmp_path, image)
    assert len(found) == (1 if whole else 3)
    assert "the primary GPT is damaged (its entries fail their CRC-32): read from the backup GPT at byte 3071488; the " \
        "primary, as it is written, lists others, which are not in the backup: 313344+147456" in found[0][3]


def test_a_damaged_gpt_with_nothing_to_replace_it_is_said(tmp_path):
    image = _gpt()
    image[:512], image[512 + 40], image[-512:] = bytes(512), 1, bytes(512)
    (whole,) = _volumes(tmp_path, image)
    assert "a GPT header at byte 512 fails its checks: its header fails its CRC-32; no backup GPT passes" in whole[3]


def _survey(tmp_path, image) -> list:
    from cdexp import diskcheck

    opened = _open(tmp_path, image)
    try:
        return [(r.start, r.end, r.kind) for r in diskcheck.survey(opened)["unexplained"]]
    finally:
        opened.close()


def test_check_disk_takes_no_size_from_a_copy_that_fails_its_checks(tmp_path):
    """A primary whose header gives 2 MiB of entries does not make the 2 MiB after it "GPT partition entries"."""
    image = _gpt(parts=[(0, 5000, 5400, "late")])
    struct.pack_into("<I", image, 512 + 80, 16384)
    image[100 * 512:101 * 512] = b"hidden" * 85 + b"!!"
    assert _survey(tmp_path, image) == [(100 * 512, 101 * 512, "unexplained")]


def test_check_disk_reports_what_a_gpt_does_not_keep(tmp_path):
    """The same bytes with the checksums made again: an unused entry, past the header, and in a long array."""
    image = _gpt()
    for header, entries in ((512, 1024), (len(image) - 512, len(image) - 512 - 16384)):
        image[entries + 20 * 128 + 60:entries + 21 * 128] = b"x" * 68
        image[header + 100:header + 110] = b"x" * 10
        _sign(image, header, entries)
    assert not any("backup" in v[3] for v in _volumes(tmp_path, image))
    unused, after = "unexplained: data in a GPT's unused entries", "unexplained: data after the end of a GPT header"
    end = len(image) - 512
    assert _survey(tmp_path, image) == [
        (604, 1024, after), (1024 + 2560, 1024 + 2688, unused),
        (end - 16384 + 2560, end - 16384 + 2688, unused), (end + 92, end + 512, after)]


def test_check_disk_names_a_long_entry_array_and_a_filled_one(tmp_path):
    from cdexp import diskcheck

    image = _gpt(parts=[(0, 5000, 5400, "late")], slots=1024)
    opened = _open(tmp_path, image)
    kinds = {r.kind for r in diskcheck.survey(opened)["regions"]}
    opened.close()
    assert any("an array of 131072 bytes: the usual one is 16384" in kind for kind in kinds)
    for slot in range(1, 1024, 2):                  # more places than are worth listing one by one
        image[1024 + slot * 128 + 40] = 1
    _sign(image, 512, 1024)
    assert _survey(tmp_path, image) == [(1024, 1024 + 131072, "unexplained: data in a GPT's unused entries")]


def test_check_disk_does_not_claim_the_end_of_a_disk_with_no_backup_there(tmp_path):
    image = _gpt()
    image[-33 * 512:] = b"\x37" + bytes(32 * 512) + b"\x37" * 511
    assert [r[0] for r in _survey(tmp_path, image)] == [len(image) - 33 * 512, len(image) - 512]
    from cdexp import diskcheck

    opened = _open(tmp_path, image)
    assert not any(r.kind.startswith("backup GPT") for r in diskcheck.survey(opened)["regions"])
    opened.close()


def test_a_partition_at_an_lba_no_disk_has_does_not_stop_check_disk(tmp_path):
    from cdexp import cli

    image = _gpt()
    image[1024 + 128 * 5 + 32:1024 + 128 * 5 + 48] = struct.pack("<QQ", 1 << 62, (1 << 62) + 9)
    _sign(image, 512, 1024)
    assert _survey(tmp_path, image) == []
    vols = disk.volumes(cli.open_any(str(tmp_path / "disk.img")))
    assert [v.offset for v in vols][:2] == [100 * 512, 900 * 512]


def test_check_disk_reports_every_entry_the_volume_list_leaves_out(tmp_path):
    """An entry with a type and no first LBA gives no partition its place, so its bytes are not called known; it is
    listed after the others, as is one that ends before it starts in its own place, from either copy."""
    image = _gpt()
    for header, entries in ((512, 1024), (len(image) - 512, len(image) - 512 - 16384)):
        image[entries + 20 * 128:entries + 20 * 128 + 32] = b"x" * 32
        image[entries + 21 * 128 + 32:entries + 21 * 128 + 48] = struct.pack("<QQ", 5100, 5050)
        _sign(image, header, entries)
    unused = "unexplained: data in a GPT's unused entries"
    end = len(image) - 512
    assert _survey(tmp_path, image) == [(1024 + 2560, 1024 + 2688, unused),
                                        (end - 16384 + 2560, end - 16384 + 2688, unused)]
    listed = [v[:2] for v in _volumes(tmp_path, image)]
    assert len(listed) == 5 and listed[3:] == [("3", 5100 * 512), ("4", 0)]
    image[512 + 40] ^= 1
    from_backup = _volumes(tmp_path, image)
    assert [v[:2] for v in from_backup] == listed and from_backup[3][2] == 0


def test_check_disk_reports_a_damaged_copys_entries_that_differ(tmp_path):
    """The volumes come from the other copy, so an entry only the damaged one has is not called known."""
    image = _gpt()
    image[1024 + 33] ^= 2
    kind = "unexplained: data in a GPT's unused entries, or unlike the copy that passes its checks"
    assert _survey(tmp_path, image) == [(1024, 1024 + 128, kind)]


def test_check_disk_places_a_damaged_backup_where_its_header_is(tmp_path):
    """An image written onto a larger disk has its backup where the old disk ended, not at the end of this one."""
    from cdexp import diskcheck

    whole = _gpt()
    was = len(whole)
    image = whole + bytes(1 << 20)
    image[was - 512 + 40] ^= 1
    image[-33 * 512:-32 * 512] = b"hidden" * 85 + b"!!"
    opened = _open(tmp_path, image)
    report = diskcheck.survey(opened)
    opened.close()
    backup = [r for r in report["regions"] if r.kind.startswith("backup GPT") and r.nonzero]
    assert backup and all(was - 512 - 16384 <= r.start and r.end <= was for r in backup)
    assert [(r.start, r.kind) for r in report["unexplained"]] == [(len(image) - 33 * 512, "unexplained")]
