"""cdexp/bothways.py: a sector 0 that reads as a file system's boot sector and as a partition table. The partitions are
listed after volume 0 where the disk bears them out, and boot code gives no false volumes. The boot code is that of
Windows and macOS in tests/fixtures; the file systems are what mkfs.fat and mkfs.ntfs wrote where those are installed,
and otherwise the few fields the check reads, made here."""

from __future__ import annotations

import gzip
import io
import random
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

from cdexp import bothways, disk, diskcheck, gptcheck
from cdexp.archive import tail
from tests.test_partsaid import LINUX, SECTORS, SIZE, Disk, P, Q, _ext4, _gpt, _image, _places, _record, _volumes

FIXTURES = Path(__file__).parent / "fixtures"
NAMES = [b"MSDOS5.0", b"MSWIN4.1", b"NTFS    ", b"EXFAT   ", b"-FVE-FS-", b"SYSLINUX", b"xxFATxxx"]
WHOLE = ("0", 0, SECTORS)
# where a table would be in an NTFS boot sector of Windows Server 2012 R2 to 2025: the end of its messages
WINDOWS_NTFS = bytes(1) + b"\r\nPress Ctrl+Alt+Del to restart\r\n" + bytes(22) + bytes.fromhex("8a01a701bf010000")


def _named(name: bytes, *entries) -> bytes:
    raw = bytearray(_record(*entries))
    raw[0:3], raw[3:11] = b"\xeb\x3c\x90", name
    return bytes(raw)


def _fat16(*entries) -> dict[int, bytes]:
    """A FAT16 boot sector (32 MiB, 2 FATs of 64 sectors from sector 1) with a table in it, and its first FAT."""
    raw = bytearray(_named(b"MSDOS5.0", *entries))
    struct.pack_into("<HBHBHHBH", raw, 11, 512, 4, 1, 2, 512, 65000, 0xF8, 64)
    raw[54:62] = b"FAT16   "
    assert diskcheck.boot_sector(bytes(raw))["fs"] == "FAT16"
    return {0: bytes(raw), 1: b"\xf8\xff\xff\xff"}


class Sparse:
    """A disk of `size` bytes, zero but for `parts` ({byte: bytes})."""
    allocated = None

    def __init__(self, size: int, parts: dict[int, bytes]):
        self.size, self.parts, self.pos = size, parts, 0

    def seek(self, to, whence=0):
        self.pos = to + (0, self.pos, self.size)[whence]
        return self.pos

    def tell(self):
        return self.pos

    def read(self, n=-1):
        n = max(0, min(n, self.size - self.pos)) if n >= 0 else self.size - self.pos
        out = bytearray(n)
        for at, raw in self.parts.items():
            low, high = max(at, self.pos), min(at + len(raw), self.pos + n)
            if low < high:
                out[low - self.pos:high - self.pos] = raw[low - at:high - at]
        self.pos += n
        return bytes(out)


# --- a real table, sector 0 made to look like a boot sector

@pytest.mark.parametrize("name", NAMES)
def test_a_name_in_sector_0_does_not_hide_the_partitions(name):
    """Eight bytes took every partition out of the list, without a word."""
    image = _image({0: _named(name, P, Q), **_ext4(64)})
    vols = _volumes(image)
    assert [v[:3] for v in vols] == [WHOLE, ("1", 64, 64), ("2", 200, 100)]
    assert disk.volumes(image, detect=False)[0].aside       # a name alone is no volume: check-disk looks between them
    assert vols[0][3].startswith("whole disk (sector 0 reads both ways: as a")
    assert "whose file system is not where it says, and as a partition table, whose partitions are listed after " \
           "this volume" in vols[0][3]


def test_a_table_that_fits_the_disk_is_listed_where_no_file_system_starts_it():
    """Nothing known starts at either place (they may be encrypted): all entries fit, and no FAT is where sector 0 puts
    one."""
    image = _image({0: _named(b"MSDOS5.0", P, Q)})
    assert _places(image) == [WHOLE, ("1", 64, 64), ("2", 200, 100)]
    vols = disk.volumes(image, detect=False)
    assert [v.aside for v in vols] == [True, False, False]          # check-disk looks between the partitions


def test_logical_partitions_behind_a_name_are_listed():
    image = _image({0: _named(b"NTFS    ", P, (5, 1000, 1000)), 1000: _record((0x83, 10, 50), (5, 100, 100)),
                    1100: _record((0x83, 10, 60))})
    assert _places(image) == [WHOLE, ("1", 64, 64), ("2", 1010, 50), ("3", 1110, 60)]


def test_an_entry_that_makes_no_sense_does_not_hide_the_others_and_is_named():
    vols = _volumes(_image({0: _named(b"MSDOS5.0", P, (0x07, 300, 100, 0x41), (0x83, 90000, 5)), **_ext4(64)}))
    assert [v[:3] for v in vols] == [WHOLE, ("1", 64, 64)]
    assert "an entry of type 0x07 (MBR, slot 1) makes no sense as a partition: 51200 bytes at byte 153600, boot flag " \
           "0x41" in vols[0][3]
    assert "(MBR, slot 2) makes no sense as a partition: 2560 bytes at byte 46080000" in vols[0][3]


@pytest.mark.parametrize("entries", [((0x83, 64, 64), (0x07, 100, 100)), ((0x83, 64, SECTORS),),
                                     ((0x83, 64, 64), (0x07, 300, 100, 0x41))], ids=["overlap", "past-end", "flag"])
def test_what_nothing_settles_is_named_and_not_listed(entries):
    vols = _volumes(_image({0: _named(b"MSDOS5.0", *entries)}))
    assert [v[:3] for v in vols] == [WHOLE]
    assert "sector 0 also reads as a partition table, but nothing known starts where its entries do: at:32768" \
        in vols[0][3]


def test_partitions_counted_in_4096_byte_sectors_are_pointed_to():
    vols = _volumes(_image({**_fat16((0x83, 64, 64)), **_ext4(512)}))
    assert [v[:3] for v in vols] == [WHOLE]
    assert "counted in 4096-byte sectors, a known file system does: try at:262144" in vols[0][3]


@pytest.mark.parametrize("sector", [512, 4096])
def test_an_ipods_table_is_read_as_before(sector):
    """An iPod classic formatted by Windows (NPS 2008 iPod0): a boot-sector header that sets no FAT size, and entries
    that each start at a real boot sector, there in 4096-byte sectors. The partitions are the list, from 0: the whole
    disk is not a volume beside them."""
    head = bytearray(_named(b"MSDOS5.0", (0x0B, 63, 500)))
    struct.pack_into("<HBH", head, 11, 512, 8, 32)
    image = _image({0: bytes(head), 63 * sector // 512: _fat16()[0]})
    (vol,) = disk.volumes(image, detect=False)
    assert (vol.label, vol.offset, vol.size) == ("0", 63 * sector, 500 * sector)
    assert f"sector 0 is a partition table that also carries a boot-sector header; {sector}-byte sectors" \
        in vol.description
    assert "both ways" not in vol.description


# --- a file system on the whole disk, and a table too

def test_a_file_system_and_partitions_are_both_listed():
    image = _image({**_fat16(P, Q), **_ext4(64)})
    vols = disk.volumes(image, detect=False)
    assert [(v.label, v.offset // 512) for v in vols] == [("0", 0), ("1", 64), ("2", 200)]
    assert "sector 0 reads both ways: as a FAT boot sector and as a partition table" in vols[0].description
    assert not vols[0].aside                    # its bytes are a volume's


def test_entries_in_a_file_system_that_is_there_are_named_only():
    vols = _volumes(_image(_fat16(P, Q)))
    assert [v[:3] for v in vols] == [WHOLE]
    assert "nothing known starts where its entries do: at:32768, at:102400" in vols[0][3]


def test_syslinux_in_front_of_an_ext4_is_an_ext4():
    """Its name says nothing of the file system behind it, whose mark does."""
    vols = _volumes(_image({0: _named(b"SYSLINUX", P), **_ext4(0)}))
    assert [v[:3] for v in vols] == [WHOLE] and "nothing known starts" in vols[0][3]


# --- a part of the disk that cannot be read says nothing

class Damaged(Disk):
    """`bad`: (first sector, sectors) that give an error."""
    bad = (0, 0)
    error = OSError(5, "Input/output error")

    def read(self, n=-1):
        at, data = self.tell(), super().read(n)
        if at < sum(self.bad) * 512 and at + len(data) > self.bad[0] * 512:
            self.seek(at)
            raise self.error
        return data


def _damaged(sectors: dict[int, bytes], first: int, count: int = 1) -> Damaged:
    image = Damaged(_image(sectors).getvalue())
    image.bad = first, count
    return image


def test_a_file_system_whose_first_structure_cannot_be_read_is_not_said_to_be_gone():
    """Both FATs, behind damaged sectors: the entries are not taken for partitions on the strength of that."""
    vols = _volumes(_damaged(_fat16(P, Q), 1, 100))
    assert [v[:3] for v in vols] == [WHOLE] and "at:32768, at:102400" in vols[0][3]
    vols = _volumes(_damaged({**_fat16((0x83, 300, 64)), **_ext4(300)}, 1, 100))
    assert [v[:3] for v in vols] == [WHOLE, ("1", 300, 64)]
    assert "as a FAT boot sector, whose file system is where the disk could not be read, and as a partition table" \
        in vols[0][3]


def test_an_mft_that_cannot_be_read_is_not_said_to_be_elsewhere():
    """Past the places every file system's mark is looked for in: only the boot sector's own fields lead there."""
    head = bytearray(_named(b"NTFS    ", P, Q))
    struct.pack_into("<HB", head, 11, 512, 8)
    struct.pack_into("<QQQ", head, 0x28, SECTORS - 1, 100, 120)         # $MFT at sector 800, its mirror at 960
    assert _places(_image({0: bytes(head)})) == [WHOLE, ("1", 64, 64), ("2", 200, 100)]
    vols = _volumes(_damaged({0: bytes(head)}, 800))
    assert [v[:3] for v in vols] == [WHOLE] and "at:32768, at:102400" in vols[0][3]


def test_an_entry_whose_place_cannot_be_read_is_not_said_to_hold_nothing():
    vols = _volumes(_damaged(_fat16((0x83, 300, 64)), 302))
    assert [v[:3] for v in vols] == [WHOLE]
    assert "nothing known starts where its entries do (not all of it could be read): at:153600" in vols[0][3]


def test_a_source_that_does_not_answer_is_raised():
    from cdexp.blob import RemoteError

    for first in (1, 302):
        image = _damaged(_fat16((0x83, 300, 64)), first)
        image.error = RemoteError("timed out")
        with pytest.raises(RemoteError):
            disk.volumes(image, detect=False)


# --- boot code

def test_exfats_fill_gives_no_volumes():
    with gzip.open(FIXTURES / "exfat-macos.img.gz") as fh:
        head = fh.read(512)
    assert head[3:11] == b"EXFAT   " and head[446:510] == b"\xf4" * 64
    for size in (SIZE, 1 << 40, 16 << 40):
        assert [v.description for v in disk.volumes(Sparse(size, {0: head}), detect=False)] == ["whole disk"]


@pytest.mark.parametrize("there", [True, False])
def test_windows_ntfs_message_is_no_entry_on_a_disk_past_983_gb(there):
    """"ress Ctrl+Alt+Del" reads as type 72 at sector 1920221984, boot flag 00: on the disk where it is 2 TB."""
    head = bytearray(_named(b"NTFS    "))
    struct.pack_into("<HB", head, 11, 512, 8)
    struct.pack_into("<QQQ", head, 0x28, (2 << 40) // 512 - 1, 786432, 2)
    head[510 - len(WINDOWS_NTFS):510] = WINDOWS_NTFS
    first = struct.unpack_from("<B3xB3xII", head, 446)
    assert first[:3] == (0, 0x72, 1920221984) and bothways.sound(first, (2 << 40) // 512)
    image = Sparse(2 << 40, {0: bytes(head), **({786432 * 4096: b"FILE0"} if there else {})})
    assert [v.description for v in disk.volumes(image, detect=False)] == ["whole disk"]


@pytest.mark.parametrize("command", [
    "mkfs.fat -I -F 12", "mkfs.fat -I -F 16", "mkfs.fat -I -F 32 -s 1", "mkfs.fat -I -F 32 -s 1 -S 512 -h 2048",
    "mkfs.ntfs -F -Q -q", "mkfs.ntfs -F -Q -q -c 65536"])
@pytest.mark.parametrize("name", [None, b"MSDOS5.0"])
def test_what_mkfs_writes_is_one_volume(tmp_path, command, name):
    tool, *args = command.split()
    path = shutil.which(tool) or shutil.which(tool, path="/usr/sbin:/sbin")
    if not path:
        pytest.skip(f"{tool} is not installed")
    file = tmp_path / "fs.img"
    with open(file, "wb") as fh:
        fh.truncate(64 << 20 if "32" in args or "ntfs" in tool else 16 << 20)
    subprocess.run([path, *args, str(file)], check=True, capture_output=True)
    data = bytearray(file.read_bytes())
    if name and tool == "mkfs.fat":
        data[3:11] = name
    image = Disk(bytes(data))
    assert [(v.label, v.offset, v.size, v.description) for v in disk.volumes(image, detect=False)] == \
        [("0", 0, image.size, "whole disk")]
    if bothways.boot_sector_name(bytes(data[:512])):
        assert bothways.described_is_there(image, bytes(data[:512]), image.size)


# --- a GPT

def _with_head(image: Disk, head: bytes, more: dict | None = None) -> Disk:
    data = bytearray(image.getvalue())
    data[:512] = head
    for sector, raw in (more or {}).items():
        data[sector * 512:sector * 512 + len(raw)] = raw
    return Disk(bytes(data))


GPT = [(LINUX, 64, 127, "one"), (LINUX, 200, 299, "two")]


def test_a_protective_mbr_with_a_name_says_so():
    vols = _volumes(_with_head(_gpt(GPT), _named(b"NTFS    ", (0xEE, 1, SECTORS - 1))))
    assert [v[:3] for v in vols] == [WHOLE, ("1", 64, 64), ("2", 200, 100)]
    assert "as an NTFS boot sector, whose file system is not where it says, and as a GPT's protective MBR" in vols[0][3]


def test_a_gpt_no_entry_protects_is_listed_and_so_are_the_entries():
    """A decoy in either table hides nothing of the other."""
    vols = _volumes(_with_head(_gpt(GPT), _named(b"NTFS    ", P, (0x83, 1000, 50))))
    assert [v[:3] for v in vols] == [WHOLE, ("1", 64, 64), ("2", 200, 100), ("3", 1000, 50)]
    assert "the partitions of the GPT at byte 512 are listed after this volume" in vols[0][3]


def test_an_earlier_gpt_under_a_file_system_is_named():
    """Its boot code holds an EE where a type is: not a protective entry (it would start at LBA 1), so the backup GPT
    of the disk's earlier use does not take the file system's place."""
    code = _fat16((0xEE, 0x74736572, 0x0D747261, 0x6C))
    image = _with_head(_gpt(GPT), code[0], {1: code[1] + bytes(508)})
    assert gptcheck.check(image).sector0 == "mbr"
    vols = _volumes(image)
    assert [v[:3] for v in vols] == [WHOLE]
    assert "lists 2 partitions, most likely from before this file system: at:OFFSET opens one, the first starts at " \
           "byte 32768" in vols[0][3]


def test_an_odd_protective_entry_still_protects_where_no_file_system_is():
    image = _with_head(_gpt(GPT), _named(b"MSDOS5.0", (0xEE, 2, SECTORS - 2)))
    assert gptcheck.check(image).sector0 == "protective"


# --- the end of the image, and hostile bytes

def test_a_foreign_trailer_is_known_on_a_disk_whose_table_has_a_name():
    """A fixed VHD's footer as the disk's last sector, which says a disk of 1 MiB: a file's, as this
    disk has partitions."""
    footer = bytearray(512)
    footer[:8] = b"conectix"
    struct.pack_into(">Q", footer, 48, 1 << 20)
    struct.pack_into(">I", footer, 60, 2)
    image = _image({0: _named(b"xxFATxxx", P), SECTORS - 1: bytes(footer)})
    assert (tail.foreign_trailer(image) or "").startswith("a fixed VHD")


@pytest.mark.parametrize("name,sectors", [
    (b"NTFS    ", {48: b"FILE"}), (b"EXFAT   ", {128: b"\xf8\xff\xff\xff"}), (b"-FVE-FS-", {48: b"-FVE-FS-"})])
def test_the_file_system_a_boot_sector_describes(name, sectors):
    head = bytearray(_named(name))
    if name == b"EXFAT   ":
        struct.pack_into("<QIIII", head, 72, SECTORS, 128, 8, 200, 100)
        head[108:110] = b"\x09\x03"
    else:
        struct.pack_into("<HB", head, 11, 512, 8)
        struct.pack_into("<QQQ", head, 0x28, SECTORS, 6, 9)
    if name == b"-FVE-FS-":
        struct.pack_into("<Q", head, 176, 48 * 512)
    assert bothways.described_is_there(_image({0: bytes(head), **sectors}), bytes(head), SIZE)
    assert not bothways.described_is_there(_image({0: bytes(head)}), bytes(head), SIZE)


def test_no_boot_sector_raises_or_loses_volume_0():
    rng = random.Random(7)
    for case in range(1500):
        head = bytearray(_fat16(P, Q)[0])
        head[3:11] = rng.choice(NAMES)
        for _ in range(rng.randrange(1, 40)):
            head[rng.randrange(11, 510)] = rng.choice((0, 1, 0x80, 0xFF, rng.randrange(256)))
        image = _image({0: bytes(head), 1: rng.choice((b"", b"\xf8\xff\xff\xff")), **_ext4(64)},
                       rng.choice((SIZE, 512, 700, 40000)))
        vols = disk.volumes(image, detect=False)
        assert "was not looked at" not in vols[0].description, case
        assert vols[0].offset == 0 or 0xEE in head[450:510:16], case


def test_the_modules_can_be_imported_in_any_order():
    import sys

    for name in ("bothways", "gptcheck", "parttable", "partsaid"):
        subprocess.run([sys.executable, "-c", f"import cdexp.{name}"], check=True, cwd=Path(__file__).parent.parent)


def test_a_disc_beside_volume_0_does_not_keep_check_disk_from_looking_between_the_partitions():
    """A disc's trees listed beside a volume whose bytes no partition in use has (disk_start's `iso`) have the same
    bytes: with volume 0 set aside, they are too."""
    from test_disk_start import ISO

    zfs = struct.pack("<Q", 0x0210DA7AB10C7A11)         # where label 0's checksum is: a pool known by it, not read
    disc = Sparse(8 << 20, {0: _named(b"NTFS    ", P, Q), 32768: ISO[32768:120000], 131032: zfs,
                            6 << 20: b"hidden" * 100})
    vols = disk.volumes(disc, detect=False)
    assert [v.label for v in vols] == ["0", "iso", "iso:joliet", "iso:iso9660", "1", "2"]
    assert [v.aside for v in vols] == [True] * 4 + [False] * 2
    assert any(r.start == 6 << 20 for r in diskcheck.survey(disc)["regions"])
    disc.parts.pop(131032)                              # and the trees of the disc alone
    vols = disk.volumes(disc, detect=False)
    assert [(v.label, v.aside) for v in vols] == [("0", True), ("0:joliet", True), ("0:iso9660", True), ("1", False),
                                                  ("2", False)]
