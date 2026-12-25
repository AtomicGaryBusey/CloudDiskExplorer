"""A FAT or exFAT volume whose root folder was overwritten with zeros: the index and volinfo say the same of it."""

import gzip
import io
import struct
from pathlib import Path

import pytest

from cdexp import cli
from cdexp.exfat import ExFAT

FIXTURES = Path(__file__).parent / "fixtures"


def _zeroed(name, free=False):
    """The volume (the partition's bytes) with its root folder's first cluster zeroed; `free`: its first FAT too, all but
    the entries before cluster 3."""
    raw = bytearray(gzip.decompress((FIXTURES / f"{name}.img.gz").read_bytes()))
    if name == "fat32-test":
        raw = raw[struct.unpack_from("<I", raw, 446 + 8)[0] * 512:]
    if name == "exfat":
        sector = 1 << raw[108]
        size = sector << raw[109]
        at = struct.unpack_from("<I", raw, 88)[0] * sector + (struct.unpack_from("<I", raw, 96)[0] - 2) * size
    else:
        bps, spc, reserved, nfats, entries, _, _, fatsz = struct.unpack_from("<HBHBHHBH", raw, 11)
        size = entries * 32 or spc * bps
        fatsz = fatsz or struct.unpack_from("<I", raw, 36)[0]
        at = (reserved + nfats * fatsz) * bps
        if free:
            for n in range(nfats):
                start = (reserved + n * fatsz) * bps
                raw[start + (12 if not entries else 4):start + fatsz * bps] = bytes(fatsz * bps - (12 if not entries else 4))
    raw[at:at + size] = bytes(size)
    return bytes(raw)


@pytest.mark.parametrize("name", ["fat16-zip", "fat32-test"])
def test_the_index_and_volinfo_say_the_same_of_a_zeroed_fat_root(name, tmp_path, capsys):
    image = tmp_path / "zeroed.img"
    image.write_bytes(_zeroed(name))
    cli.main(["ls", str(image)])
    said = "".join(capsys.readouterr())
    assert "it reads as zeros, though the FAT says that " in said and "it was overwritten or wiped" in said
    assert "it is damaged or overwritten on the disk" in said and "holds no live entry" not in said
    cli.main(["volinfo", str(image)])
    said = "".join(capsys.readouterr())
    assert "the root directory reads as zeros" in said and "it was overwritten or wiped" in said
    assert "no file system is left" not in said


def test_a_fat_volume_just_formatted_is_not_said_to_be_unreadable(tmp_path, capsys):
    """With no label, its root is all zeros too, and its FAT gives no cluster to a file."""
    image = tmp_path / "formatted.img"
    image.write_bytes(_zeroed("fat16-zip", free=True))
    cli.main(["ls", str(image)])
    assert "overwritten" not in "".join(capsys.readouterr())


def test_a_zeroed_exfat_root():
    data = _zeroed("exfat")
    fs = ExFAT(io.BytesIO(data))
    assert fs.cdexp_not_opened == ["all of its root folder: it reads as zeros (it was overwritten or wiped), so nothing names "
                                   "the volume's files"]
    # one that holds something, but not the bitmap's entry
    sector = 1 << data[108]
    at = struct.unpack_from("<I", data, 88)[0] * sector + ((struct.unpack_from("<I", data, 96)[0] - 2) * sector << data[109])
    other = bytearray(data)
    other[at] = 0x83
    assert "does not name the allocation bitmap" in ExFAT(io.BytesIO(bytes(other))).cdexp_not_opened[0]
