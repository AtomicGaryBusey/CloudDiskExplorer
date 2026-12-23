"""cdexp/partsaid.py and cdexp/disklabel.py: everything a partition table names is listed or named, with what is odd
about it, and the volumes listed before keep their numbers. The tables are made here; three labels are the bytes fdisk,
sfdisk and parted wrote."""

from __future__ import annotations

import gzip
import io
import random
import struct
import uuid
import zlib
from pathlib import Path

import pytest

from cdexp import disk, diskcheck, parttable

FIXTURES = Path(__file__).parent / "fixtures"
SECTORS = 8192
SIZE = SECTORS * 512
LINUX = uuid.UUID("0fc63daf-8483-4772-8e79-3d69d8477de4")
FREEBSD = uuid.UUID("516e7cb4-6ecf-11d6-8ff8-00022d09712b")


class Disk(io.BytesIO):
    allocated = None

    @property
    def size(self):
        return len(self.getbuffer())


def _record(*entries, signature: bool = True) -> bytes:
    raw = bytearray(512)
    for slot, entry in enumerate(entries):
        if entry:
            kind, first, count, *boot = entry
            struct.pack_into("<B3xB3xII", raw, 446 + 16 * slot, boot[0] if boot else 0, kind, first, count)
    raw[510:512] = b"\x55\xaa" if signature else bytes(2)
    return bytes(raw)


def _image(sectors: dict[int, bytes], size: int = SIZE) -> Disk:
    data = bytearray(size)
    for sector, raw in sectors.items():
        data[sector * 512:sector * 512 + len(raw)] = raw
    return Disk(bytes(data[:size]))


def _gpt(entries: list, sectors: dict | None = None, size: int = SIZE) -> Disk:
    """`entries`: (type, first block, last block, name) by slot."""
    table = bytearray(128 * 128)
    for slot, (kind, first, last, name) in enumerate(entries):
        struct.pack_into("<16s16sQQQ72s", table, slot * 128, kind.bytes_le, uuid.UUID(int=slot + 1).bytes_le, first,
                         last, 0, name.encode("utf-16-le"))

    def header(here: int, other: int, at: int) -> bytes:
        raw = bytearray(92)
        struct.pack_into("<8sIIIIQQQQ16sQIII", raw, 0, b"EFI PART", 0x10000, 92, 0, 0, here, other, 34, SECTORS - 34,
                         bytes(16), at, 128, 128, zlib.crc32(table))
        struct.pack_into("<I", raw, 16, zlib.crc32(raw))
        return bytes(raw)

    end = SECTORS - 1
    return _image({0: _record((0xEE, 1, end)), 1: header(1, end, 2), 2: bytes(table), end - 32: bytes(table),
                   end: header(end, 1, end - 32), **(sectors or {})}, size)


def _volumes(image: Disk) -> list[tuple]:
    return [(v.label, v.offset // 512, v.size // 512, v.description) for v in disk.volumes(image, detect=False)]


def _places(image: Disk) -> list[tuple]:
    return [v[:3] for v in _volumes(image)]


P, Q = (0x83, 64, 64), (0x07, 200, 100)
EXT4 = {2: struct.pack("<56xH", 0xEF53)}            # an ext superblock's mark, two sectors into its volume


def _ext4(at: int) -> dict:
    return {at + 2: EXT4[2]}


# --- a table one entry of which cannot be followed

def test_an_extended_partition_past_the_end_does_not_hide_the_others():
    """dissect.volume gave the whole table up, and the disk was listed as one volume, without a word."""
    image = _image({0: _record(P, Q, (5, 100000, 100))})
    found = _volumes(image)
    assert [v[:3] for v in found] == [("0", 0, SECTORS), ("1", 64, 64), ("2", 200, 100)]
    assert found[0][3] == ("whole disk (the extended partition starts at sector 100000, past the disk's end: what its "
                           "chain lists from there cannot be read)")


def test_a_link_past_the_end_does_not_hide_the_partitions_before_it():
    image = _image({0: _record(P, (5, 2048, 100000), (0x07, 200000, 10)),
                    2048: _record((0x83, 64, 128), (5, 50000, 600))})
    found = _volumes(image)
    assert [v[:3] for v in found] == [("0", 0, SECTORS), ("1", 64, 64), ("2", 200000, 10), ("3", 2112, 128)]
    assert "a link in the EBR at sector 2048 names sector 52048, past the disk's end" in found[0][3]


def test_check_disk_looks_outside_the_partitions_added_beside_the_whole_disk():
    image = _image({0: _record(P, Q, (5, 100000, 100)), 3000: b"hidden" * 85 + b"!!"})
    assert [(r.start, r.end) for r in diskcheck.survey(image)["unexplained"]] == [(3000 * 512, 3001 * 512)]


def test_a_second_extended_partitions_own_partitions_are_listed_after_the_others():
    """Its chain was read as if it were counted from the first one's start; Linux reads each from its own."""
    image = _image({0: _record((5, 2048, 1000), P, (5, 4096, 1000)), 2048: _record((0x83, 64, 128)),
                    4096: _record((0x07, 64, 256), (5, 512, 100)), 4608: _record((0x0B, 1, 9))})
    found = _volumes(image)
    assert [v[:3] for v in found] == [("0", 2112, 128), ("1", 64, 64), ("2", 4160, 256), ("3", 4609, 9)]
    said = "(in a second extended partition, which fdisk ignores)"
    assert [said in v[3] for v in found] == [False, False, True, True]


def test_an_entry_that_cannot_be_a_volume_is_named():
    (one,) = _volumes(_image({0: _record(P, (0x07, 300, 0))}))
    assert "an entry of type 0x07 (MBR, slot 1) has no sectors: it starts at byte 153600" in one[3]
    whole, = _volumes(_image({0: _record((0x83, 64, 64, 0x41), (5, 90000, 9))}))
    assert "no entry of it makes sense" in whole[3] and "they name bytes 32768, 46080000" in whole[3]


def test_more_partitions_than_are_added_are_counted():
    chain = {0: _record(P, (5, 2048, 100), (5, 100000, 1), (0x07, 100000, 1))}
    for n in range(200):
        chain[2048 + n * 2] = _record((0x83, 1, 1), (5, n * 2 + 2, 1) if n < 199 else None)
    found = _volumes(_image(chain))
    assert len(found) == 1 + 128 and "74 more partitions the table names are not listed" in found[0][3]


def test_hostile_tables_raise_nothing_and_lose_no_volume():
    rng = random.Random(7)
    kinds = (0, 5, 0x0F, 0x83, 0x07, 0xA5, 0xEE)
    for _ in range(400):
        def entry():
            if rng.random() < 0.3:
                return None
            return (rng.choice(kinds), rng.choice([rng.randrange(SECTORS), rng.getrandbits(32), 0]),
                    rng.choice([rng.randrange(900), rng.getrandbits(32), 0]),
                    rng.choice([0, 0, 0x80, rng.randrange(256)]))
        sectors = {n: _record(*(entry() for _ in range(4)), signature=rng.random() < 0.8)
                   for n in [0, *(rng.randrange(SECTORS) for _ in range(6))]}
        sectors.update({n: rng.randbytes(512) for n in (rng.randrange(1, SECTORS) for _ in range(3))})
        image = _image(sectors)
        found = _volumes(image)
        assert not any("not looked at" in v[3] for v in found)
        assert [int(v[0]) for v in found if v[0].isdigit()] == list(range(sum(v[0].isdigit() for v in found)))
        have = {(v.offset, v.size) for v in disk.volumes(image, detect=False)}
        for e in parttable.read(image)["entries"]:
            if e["in"] == "MBR" and e["type"] not in ("0x00", "0xee") and not e["extended"] and e["size"]:
                assert (e["start"], e["size"]) in have or str(e["start"]) in found[0][3]


# --- BSD slices

def _label(*parts, count: int | None = None) -> bytes:
    """A 32-bit BSD disklabel; `parts`: (sectors, first sector, type)."""
    raw = bytearray(148)
    struct.pack_into("<I", raw, 0, 0x82564557)
    struct.pack_into("<I", raw, 132, 0x82564557)
    struct.pack_into("<H", raw, 138, len(parts) if count is None else count)
    raw += b"".join(struct.pack("<IIIBBH", size, first, 0, kind, 0, 0) for size, first, kind in parts)
    total = 0
    for word, in struct.iter_unpack("<H", raw):
        total ^= word
    struct.pack_into("<H", raw, 136, total)
    return bytes(raw)


def _slice(label: bytes, sectors: dict | None = None) -> list[tuple]:
    return _volumes(_image({0: _record(P, (0xA5, 2048, 4096)), 2049: label, **(sectors or {})}))


@pytest.mark.parametrize("parts,why", [
    ([(1024, 16, 7), (512, 1040, 1), (4096, 0, 0), (2000, 1600, 7)],                # newer FreeBSD
     "counted from the slice's start: partition c starts at 0 and fits the slice"),
    ([(1024, 2064, 7), (512, 3088, 1), (4096, 2048, 0), (2000, 3648, 7)],           # older FreeBSD
     "counted from the disk's start: partition c starts where the slice does"),
    ([(1024, 2064, 7), (512, 3088, 1), (8192, 0, 0), (2000, 3648, 7)],              # OpenBSD: c is the disk
     "counted from the disk's start: partition c is larger than the slice")])
def test_a_bsd_slices_partitions_are_where_they_are_on_the_disk(parts, why):
    """They were listed as if the slice began at the disk's first byte, and the slice itself was not listed."""
    found = _slice(_label(*parts))
    assert [v[:3] for v in found] == [("0", 64, 64), ("1", 2064, 1024), ("2", 3088, 512), ("3", 3648, 2000),
                                      ("4", 2048, 4096)]
    assert found[1][3] == "type=BSD 7 (4.2BSD) (partition a of the BSD slice at byte 1048576)"
    assert found[4][3] == f"type=0xa5 (MBR: FreeBSD) (holds a BSD disklabel: partitions a, b, d, {why})"


# fdisk (util-linux 2.39) wrote this one in a slice of 100,000 sectors at 2048: a and b, c the slice, d the whole disk,
# and e, whose type was left "unused"
FDISK = bytes.fromhex(
    "57455682060000000000000000000000000000000000000000000000000000000000000000000000000200003f000000ff00000008000000"
    "c13e000008f601000000000000000000100e0100000000000000000000000000200000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000000057455682dd7b050000200000002000000150000010080000000000000700000001280000"
    "307500000000000001000000a086010000080000000000000000000008f601000000000000000000000000000128000060ea000000000000"
    "00000000")


def test_the_label_fdisk_writes_is_read_as_fdisk_lists_it():
    found = _volumes(_image({0: _record((0xA5, 2048, 100000)), 2049: FDISK}, 128520 * 512))
    assert [v[1:3] for v in found] == [(2064, 20481), (30000, 10241), (2048, 100000), (60000, 10241)]
    assert found[2][3].endswith("partitions a, b, e, counted from the disk's start: partition c starts where the slice "
                                "does)")                                    # and its checksum is right


def test_netbsds_partition_d_is_the_whole_disk_and_no_volume():
    found = _slice(_label((1024, 2064, 7), (512, 3088, 1), (0, 0, 0), (8192, 0, 0)))
    assert [v[1] for v in found] == [64, 2064, 3088, 2048]
    assert "partitions a, b, counted from the disk's start: partition d is larger than the slice" in found[3][3]


def test_a_file_system_tells_where_a_label_counts_from_when_partition_c_does_not():
    silent = _label((1024, 2064, 7), (512, 3088, 1))
    found = _slice(silent, _ext4(2064))
    assert found[1][1] == 2064 and "disk's start: only so does a known file system start where one is" in found[3][3]
    found = _slice(silent, _ext4(4112))
    assert found[1][1] == 4112 and "slice's start: only so does a known file system start where one is" in found[3][3]
    found = _slice(silent, _ext4(2064) | _ext4(4112))
    assert "both ways of counting fit: counted from the disk's start, at:1056768" in found[3][3]
    found = _slice(silent)
    assert found[1][1] == 4112
    assert "confirms it (from the disk's start: at:1056768, at:1581056)" in found[3][3]


def test_a_file_system_where_partition_c_does_not_put_one_is_said():
    """The label is the disk's to write: what it says is followed, and what speaks against it is told."""
    found = _slice(_label((1024, 2064, 7), (512, 3088, 1), (4096, 0, 0)), _ext4(2064))
    assert found[1][1] == 4112
    assert "; a known file system is where the other way puts one: counted from the disk's start, at:1056768" in \
        found[3][3]


def test_a_labels_odd_partitions_are_listed_or_named():
    found = _slice(_label((10, 2064, 7), (20, 3000, 0), (4096, 2048, 0), (30, 100, 7)))
    assert [v[1:3] for v in found] == [(64, 64), (2064, 10), (2048, 4096), (3000, 20), (100, 30)]
    assert found[3][3].endswith("partition b of the BSD slice at byte 1048576, whose type marks it unused)")
    found = _slice(_label((10, 5064, 7), (5, 10, 7), (4096, 5000, 0)))         # b would start before the disk does
    assert "partition b starts 1506304 bytes before the disk does" in found[-1][3]


def test_a_label_that_claims_too_many_partitions_or_has_a_wrong_checksum_is_said():
    found = _slice(_label((10, 16, 7), (0, 0, 0), (4096, 0, 0), count=65535))
    assert "it says it has 65535 partitions: the first 64 are read" in found[-1][3]
    raw = bytearray(_label((10, 16, 7), (0, 0, 0), (4096, 0, 0)))
    raw[20] ^= 1
    assert "its checksum does not match" in _slice(bytes(raw))[-1][3]


def test_dragonflys_64_bit_label_counts_bytes_from_the_slice():
    raw = bytearray(200)
    struct.pack_into("<IIII", raw, 0, 0xC4464C59, 0, 0, 2)
    raw += struct.pack("<QQB47x", 8192, 65536, 22) + struct.pack("<QQB47x", 81920, 4096, 1)
    found = _volumes(_image({0: _record(P, (0x6C, 2048, 4096)), 2049: bytes(raw)}))
    assert [v[1:3] for v in found] == [(64, 64), (2064, 128), (2208, 8), (2048, 4096)]
    assert "BSD 22 (HAMMER)" in found[1][3]


def test_check_disk_looks_between_a_slices_partitions():
    image = _image({0: _record(P, (0xA5, 2048, 4096)), 2049: _label((1024, 16, 7), (0, 0, 0), (4096, 0, 0)),
                    5000: b"hidden" * 85 + b"!!"})
    assert (5000 * 512, 5001 * 512) in [(r.start, r.end) for r in diskcheck.survey(image)["unexplained"]]


def test_auto_takes_a_slices_partition_not_the_slice_around_it():
    """Partition a often starts where the slice does, so the same file system is seen at both, the slice the larger."""
    ext4 = gzip.open(FIXTURES / "linux-ext4.img.gz").read()
    count = len(ext4) // 512
    image = _image({0: _record(P, (0xA5, 2048, count + 99)), 2048: ext4,
                    2049: _label((count, 0, 17), (0, 0, 0), (count + 99, 0, 0))}, (2048 + count + 99) * 512)
    assert [(v.label, v.offset // 512, v.aside, v.fs_type) for v in disk.volumes(image)] == [
        ("0", 64, False, None), ("1", 2048, False, "ext"), ("2", 2048, True, "ext")]
    assert disk.get_volume(image, "auto").label == "1"


def test_a_gpts_bsd_partition_is_listed_with_its_label_and_without():
    """Without one, dissect.volume gave the whole GPT up: the disk was listed as one volume."""
    entries = [(LINUX, 40, 100, "a"), (FREEBSD, 2048, 6143, "bsd"), (LINUX, 7000, 7100, "z")]
    found = _volumes(_gpt(entries, {2049: _label((1024, 16, 7), (512, 1040, 1), (4096, 0, 0))}))
    assert [v[1:3] for v in found] == [(40, 61), (2064, 1024), (3088, 512), (7000, 101), (2048, 4096)]
    found = _volumes(_gpt(entries))
    assert [v[1:3] for v in found] == [(0, SECTORS), (40, 61), (2048, 4096), (7000, 101)]
    assert "partition table not readable: Invalid BSD disklabel magic" in found[0][3]
    assert found[2][3] == f"type={FREEBSD} bsd (no BSD disklabel in its second sector)"


# --- 4096-byte sectors

def _boot() -> bytes:
    raw = bytearray(512)
    raw[0:11], raw[510:512] = b"\xeb\x52\x90NTFS    ", b"\x55\xaa"
    return bytes(raw)


def test_an_mbr_that_counts_in_4096_byte_sectors_is_said_to():
    sectors = {0: _record((0x07, 16, 32), (5, 256, 300)), 16 * 8: _boot(), 256 * 8: _record((0x83, 8, 16)),
               264 * 8: _boot()}
    found = _volumes(_image(sectors))
    assert [v[:3] for v in found] == [("0", 16, 32)]
    assert "counted in 4096-byte sectors one does: try at:65536, at:1081344" in found[0][3]
    assert "4096-byte" not in _volumes(_image({**sectors, 16: _boot()}))[0][3]          # 512-byte sectors fit
    assert "4096-byte" not in _volumes(_image({0: sectors[0]}))[0][3]                   # nothing at either


# --- a partition that ends before it starts

def test_a_gpt_partition_that_ends_before_it_starts_has_no_size():
    """Its size was negative when read from the primary GPT."""
    found = _volumes(_gpt([(LINUX, 500, 400, "rev"), (LINUX, 600, 700, "ok")]))
    assert [v[:3] for v in found] == [("0", 500, 0), ("1", 600, 101)]
    assert found[0][3].endswith("rev (it ends before it starts, at block 400 from 500, so its size is not known: "
                                "at:256000 opens what is there)")


# --- entries that say they are unused, or start where the table is

def test_an_entry_of_type_0_that_gives_a_place_is_listed_last():
    image = _image({0: _record(P, (0, 1024, 2048), (0x07, 4096, 128)), 1500: b"hidden" * 85 + b"!!"})
    found = _volumes(image)
    assert [v[:3] for v in found] == [("0", 64, 64), ("1", 4096, 128), ("2", 1024, 2048)]
    assert found[2][3] == ("type=0x00 (MBR: unused) (an entry of type 0, which marks it unused, still gives this "
                           "place)")
    assert [r.start for r in diskcheck.survey(image)["unexplained"]] == [1500 * 512]    # reported all the same
    assert _places(_image({0: _record((0, 1024, 2048))})) == [("0", 0, SECTORS), ("1", 1024, 2048)]
    assert "an entry of type 0 (MBR, slot 1) gives 1024 bytes at byte 0: at:0 opens them" in \
        _volumes(_image({0: _record(P, (0, 0, 2))}))[0][3]


def test_a_gpt_entry_that_starts_at_lba_0_is_listed_last():
    found = _volumes(_gpt([(LINUX, 0, 100, "at0"), (LINUX, 200, 300, "ok")]))
    assert [v[:3] for v in found] == [("0", 200, 101), ("1", 0, 101)]
    assert found[1][3].endswith("at0 (its entry starts at LBA 0, where the partition table itself is)")


# --- what is odd about a partition that is listed

def test_partitions_of_a_record_with_no_signature_are_marked():
    image = _image({0: _record(P, (5, 2048, 4000)),
                    2048: _record((0x83, 64, 128), (0x83, 512, 600), signature=False)})
    found = _volumes(image)
    assert [v[1] for v in found] == [64, 2112, 2560]
    said = "(listed by an extended boot record with no 55 AA signature)"
    assert [said in v[3] for v in found] == [False, True, True]


def test_overlaps_and_ends_past_the_disk_are_said():
    found = _volumes(_image({0: _record((0x83, 64, 1000), (0x07, 500, 1000), (0x0B, 600, 10), (0x83, 64, 1000))}))
    assert [v[3].rsplit(") ", 1)[-1] for v in found[1:]] == ["(overlaps volume 0)", "(overlaps volume 1)",
                                                             "(overlaps volume 0)"]
    assert "overlaps" not in found[0][3]
    found = _volumes(_image({0: _record(P, (0x07, 100, 50), (5, 100000, 1))}))          # volume 0 is the whole disk
    assert found[2][0] == "2" and found[2][3].endswith("(overlaps volume 1)")
    found = _volumes(_image({0: _record(P, (0x07, 4096, 100000), (0x07, 200000, 500))}))
    assert found[1][3].endswith("(runs past the end of the disk, which holds 2097152 of its 51200000 bytes)")
    assert found[2][3].endswith("(starts past the end of the disk)")
    found = _volumes(_gpt([(LINUX, 40, 100, "a"), (LINUX, 6000, 7000, "tail")], size=4000 * 512))
    assert found[1][3].endswith("tail (starts past the end of the disk)")


def test_a_gpt_entry_whose_type_is_all_zeros_is_marked():
    found = _volumes(_gpt([(uuid.UUID(int=0), 40, 100, "ghost"), (LINUX, 200, 300, "ok")]))
    assert [v[:2] for v in found] == [("0", 40), ("1", 200)]
    assert found[0][3].endswith("ghost (its type is all zeros, which marks an entry unused)")


# --- disk labels that are not read as partitions

SUN = [(0, "4c696e75782063796c203820616c7420302068642032353520736563203633"), (131, "01"), (141, "08008300000082"),
    (188, "600ddeee"), (420, "15180008"), (431, "010008000000ff003f"), (450, "a0"), (455, "030000a0"),
    (508, "dabe12e3")]
BSD_AT_64 = [(64, "5745568204"), (105, "02000020000000040000001000000080"), (125, "08"), (136, "100e01"),
    (196, "57455682a0c303000020000000200000c001000040"), (224, "08"), (229, "0200000002"), (240, "08"),
    (504, "db3b5b824b715682")]


def _written(pieces, size: int) -> Disk:
    raw = bytearray(size)
    for at, data in pieces:
        raw[at:at + len(data) // 2] = bytes.fromhex(data)
    return Disk(bytes(raw))


def test_a_sun_and_a_bsd_disk_label_in_sector_0_are_named_with_what_they_list():
    """The first is sfdisk's (two partitions of 20 MiB on 64), the second parted's (64s to 511s, 512s to 1023s)."""
    (sun,) = _volumes(_written(SUN, 64 << 20))
    assert sun[3] == ("whole disk (a Sun disk label, which cdexp does not read as partitions, lists a at:0 (20971520 "
                      "bytes), b at:24675840 (20971520 bytes))")
    (bsd,) = _volumes(_written(BSD_AT_64, 1 << 20))
    assert "a BSD disk label at byte 64, which cdexp does not read as partitions, lists a at:32768 (229376 bytes), " \
        "b at:262144 (262144 bytes)" in bsd[3]
    broken = bytearray(_written(SUN, 1 << 20).getvalue())
    broken[1] ^= 1
    (sun,) = _volumes(Disk(bytes(broken)))
    assert "at:24675840 (20971520 bytes, past the end of the disk)" in sun[3]
    assert "; its checksum does not match" in sun[3]
