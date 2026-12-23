"""Damaged disk image containers: an error or a note, never zeros or another place's bytes read as the disk's. Each
image is made here (dynamic_vhd and vhdx_image are tests/test_secreview_containers.py's builders) and damaged in the one
place under test; what qemu-img does with the same damage is given where it was tried (7.2 or later, 2026-12-23)."""

import struct

import pytest

from cdexp import cli, vhd
from test_secreview_containers import _vhd_checksum, dynamic_vhd

MB = 1 << 20


def _open(tmp_path, data, name="disk.img"):
    path = tmp_path / name
    path.write_bytes(data)
    return cli.open_any(str(path))


# -- VHD ----------------------------------------------------------------------------------------------------------

def _stored_vhd() -> bytearray:
    """4 MB in two blocks, both stored, the second after the first."""
    image = bytearray(dynamic_vhd(bat=[8, 8 + 1 + 4096]))[:4096]
    for value in (0x11, 0x22):
        image += b"\xff" * 512 + bytes([value]) * (2 * MB)
    return image + image[:512]


def test_a_dynamic_vhd_cut_short_is_still_read_as_one(tmp_path):
    """It was opened as a raw disk of the VHD file's own bytes, without a word: only the end was looked at."""
    whole = _stored_vhd()
    disk = _open(tmp_path, whole)
    assert disk.read(4 * MB) == b"\x11" * (2 * MB) + b"\x22" * (2 * MB) and "footer" not in disk.describe()
    disk.close()
    disk = _open(tmp_path, whole[:-600 * 1024])
    assert isinstance(disk, vhd.VhdDisk) and disk.size == 4 * MB
    assert "no footer at the end of the file" in disk.describe()
    assert disk.read(2 * MB) == b"\x11" * (2 * MB)
    disk.seek(4 * MB - 512)
    with pytest.raises(vhd.VhdReadError, match="short read"):
        disk.read(512)
    disk.close()


def test_a_vhd_footer_that_fails_its_checksum_gives_way_to_its_copy(tmp_path):
    whole = _stored_vhd()
    whole[-512 + 48 + 5] ^= 0x10                    # the size, in the footer at the end alone
    disk = _open(tmp_path, whole)
    assert disk.size == 4 * MB and "fails its checksum: read from the copy at its start" in disk.describe()
    disk.close()
    disk.close()


def test_a_raw_disk_that_starts_with_the_word_conectix_stays_raw(tmp_path):
    for edit in ("checksum", "fixed"):
        start = bytearray(_stored_vhd()[:512])
        if edit == "fixed":
            start[60:64] = struct.pack(">I", 2)
            _vhd_checksum(start, 64)
        else:
            start[100] ^= 1
        disk = _open(tmp_path, bytes(start) + bytes(MB))
        assert disk.size == MB + 512 and not isinstance(disk, vhd.VhdDisk)
        disk.close()
