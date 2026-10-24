"""AD1, FTK Imager's logical image, recognized and refused by name (cdexp/ad1.py): not read yet. The headers here are
laid out as dissect.evidence's ad1 module reads them (no real AD1 file to test against yet)."""

import struct

import pytest

from cdexp import ad1, cli


def _segment(number=1, count=2, version=4, name=b"C:\\Users\\Alice\\Documents"):
    head = ad1.SEGMENT + struct.pack("<IIIIQI", 1, 2, number, count, 1 << 30, 512)
    head += bytes(512 - len(head))
    image = ad1.LOGICAL + struct.pack("<IIIQQI", version, 1, 65536, 0, 0, len(name))
    image += (b"AD\0\0" + bytes(40) if version >= 4 else b"") + name
    return head + image + bytes(4096)


def test_an_ad1_is_refused_by_name_with_what_its_header_says(tmp_path):
    path = tmp_path / "evidence.ad1"
    path.write_bytes(_segment())
    with pytest.raises(SystemExit) as exc:
        cli.open_any(str(path))
    assert str(exc.value) == ("AD1: an AD1 logical image, as FTK Imager writes (segment 1 of 2, version 4, "
                              "of 'C:\\\\Users\\\\Alice\\\\Documents'): it holds files, not a disk; not supported yet")
    path.write_bytes(_segment(version=3, name=b"/home/alice"))
    with pytest.raises(SystemExit, match=r"version 3, of '/home/alice'\)"):
        cli.open_any(str(path))
    second = tmp_path / "evidence.ad2"
    second.write_bytes(_segment(number=2))
    with pytest.raises(SystemExit, match=r"segment 2 of 2, the logical image header is in segment 1 \(.ad1\)"):
        cli.open_any(str(second))


def test_an_encrypted_ad1_and_a_damaged_header(tmp_path):
    path = tmp_path / "locked.ad1"
    path.write_bytes(ad1.ADCRYPT + bytes(4096))
    with pytest.raises(SystemExit, match="^AD1: an AD1 logical image encrypted by FTK Imager \\(ADCRYPT\\)"):
        cli.open_any(str(path))
    short = tmp_path / "short.ad1"
    short.write_bytes(ad1.SEGMENT + b"\x01")        # the header cut short: still refused, by its magic alone
    with pytest.raises(SystemExit, match="^AD1: an AD1 logical image, as FTK Imager writes: it holds files"):
        cli.open_any(str(short))
    with open(tmp_path / "locked.ad1", "rb") as fh:
        assert ad1.kind_of(fh) == "adcrypt"
    plain = tmp_path / "plain.img"
    plain.write_bytes(bytes(4096))
    with open(plain, "rb") as fh:
        assert ad1.kind_of(fh) is None and ad1.refusal(fh) is None
