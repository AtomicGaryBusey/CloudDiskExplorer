"""An image that was cut short, of a file system with no partition table: what its own size says (cdexp/ownsize.py)."""

import gzip
import io
import lzma
import struct
from pathlib import Path

import pytest

from cdexp import cli, disk, ownsize

from test_gui import env, server  # noqa: F401 (fixtures)

FIXTURES = Path(__file__).parent / "fixtures"
SAID = "the file system says it is "
IMAGES = {
    "ext": "ext2-full-directory.img.gz", "xfs": "kernel-xfs-v5.img.xz", "btrfs": "btrfs-plain.img.gz",
    "ntfs": "ntfs-meta.img.gz", "fat": "fat16-zip.img.gz", "exfat": "exfat-deleted-dirs.img.gz", "hfs": "hfs-finder.img.gz",
    "f2fs": "f2fs-android.img.gz", "reiserfs": "kernel-reiserfs-cut.img.xz", "ufs": "ufs1-groups.img.gz",
    "erofs": "erofs-chunked.img.gz", "cramfs": "cramfs-be.img.xz", "iso9660": "optical-xorriso.iso.gz",
}


class Image(io.BytesIO):
    allocated = None

    @property
    def size(self) -> int:
        return len(self.getbuffer())


def _image(name: str) -> bytes:
    data = (FIXTURES / name).read_bytes()
    return gzip.decompress(data) if name.endswith(".gz") else lzma.decompress(data)


def _said(data: bytes, kind: str) -> list[str]:
    return [v.description for v in disk.volumes(Image(data)) if v.fs_type == kind]


@pytest.mark.parametrize("kind", IMAGES)
def test_a_file_system_larger_than_its_image_is_said_to_be(kind):
    """Nothing was said: a copy that stopped at 60% was listed as a whole volume."""
    data = _image(IMAGES[kind])
    whole = _said(data, kind)
    assert whole and not any(SAID in text for text in whole), whole
    size = len(data) * 6 // 10 // 4096 * 4096
    cut = _said(data[:size], kind)
    assert cut and all(SAID in text and f" bytes and {size} are here: what lay in the last " in text for text in cut), cut


@pytest.mark.parametrize("name", ["ufs2.img.gz", "cramfs.img.xz", "kernel-xfs-v4.img.xz"])
def test_the_other_forms_of_a_kind(name):
    data = _image(name)
    vol = disk.volumes(Image(data[:len(data) * 6 // 10 // 4096 * 4096]))[0]
    assert SAID in vol.description, vol.description


def test_an_ext_file_system_with_64_bit_numbers():
    sb = bytearray(1024)
    struct.pack_into("<I", sb, 4, 5)
    struct.pack_into("<I", sb, 24, 2)
    sb[0x38:0x3A] = b"\x53\xef"
    struct.pack_into("<I", sb, 0x150, 1)                # not a number of blocks unless the feature is set
    struct.pack_into("<I", sb, 96, 0x02)                # another feature
    assert ownsize._ext(io.BytesIO(bytes(1024) + sb), None) == 5 * 4096
    struct.pack_into("<I", sb, 96, 0x80)
    assert ownsize._ext(io.BytesIO(bytes(1024) + sb), None) == ((1 << 32) + 5) * 4096
    struct.pack_into("<I", sb, 24, 60)
    assert ownsize._ext(io.BytesIO(bytes(1024) + sb), None) is None


def test_a_ufs1_file_system_gives_its_size_in_the_older_field():
    """Its fs_size is 0 where it was made before UFS2."""
    from types import SimpleNamespace as Made

    for version, size in ((1, 7), (2, 9)):
        fs = Made(fs=Made(version=version, fragment_size=1024, sb=Made(fs_old_size=7, fs_size=9 if version == 2 else 0)))
        assert ownsize._ufs(None, fs) == size * 1024


@pytest.mark.parametrize("kind", [k for k in ownsize.SIZES if k not in ("ufs", "f2fs", "reiserfs")])
def test_a_start_that_is_not_there_gives_no_size(kind):
    """The volume can have been opened by a copy of its start."""
    for data in (b"", bytes(100_000), b"\xff" * 100_000):
        assert ownsize.SIZES[kind](io.BytesIO(data), None) is None


def test_info_and_a_split_set_say_it(tmp_path, env, capsys):  # noqa: F811
    data = _image("ext2-full-directory.img.gz")
    third = len(data) // 3 // 4096 * 4096
    for n in range(3):
        (tmp_path / f"disk.img.{n + 1:03d}").write_bytes(data[n * third:(n + 1) * third if n < 2 else None])
    first = tmp_path / "disk.img.001"
    cli.main(["info", str(first)])
    out = " ".join(capsys.readouterr().out.split())
    assert SAID not in out and "INCOMPLETE" not in out
    (tmp_path / "disk.img.003").unlink()
    for command in ("info", "check-disk"):
        cli.main([command, str(first)])
        out = " ".join(capsys.readouterr().out.split())
        assert ("INCOMPLETE, most likely: volume 0 goes on past the last part that is here, so disk.img.003 and those after "
                "it can be missing") in out, (command, out)
    first.rename(tmp_path / "alone.img")
    cli.main(["info", str(tmp_path / "alone.img")])
    out = " ".join(capsys.readouterr().out.split())
    assert f"{SAID}{len(data)} bytes and {third} are here" in out and "INCOMPLETE" not in out


def test_the_api_gives_what_is_missing_as_a_number(tmp_path, env, server):  # noqa: F811
    data = _image("ext2-full-directory.img.gz")
    for name, held in (("whole", data), ("cut", data[:600 * 1024])):
        (tmp_path / f"{name}.img").write_bytes(held)
        cli.main(["add", name, str(tmp_path / f"{name}.img")])
    assert "missing_bytes" not in server.json("GET", "/api/disks/whole")["volumes"][0]
    assert server.json("GET", "/api/disks/cut")["volumes"][0]["missing_bytes"] == len(data) - 600 * 1024
    assert "volume-missing-bytes" in server.json("GET", "/api/info")["features"]


def test_an_apfs_container_gives_the_number_too():
    pytest.importorskip("dissect.apfs")
    from cdexp.udif import UdifDisk

    with open(FIXTURES / "dmg-apfs-lzma.dmg", "rb") as fh:
        found = next(v for v in disk.volumes(UdifDisk(fh)) if "APFS container" in v.description)
        found.fh.seek(0)
        data = found.fh.read(found.size)
    whole, cut = (next(v for v in disk.volumes(Image(held)) if "APFS container" in v.description)
                  for held in (data, data[:-(1 << 20)]))
    assert whole.missing_bytes is None and cut.missing_bytes == 1 << 20


def test_a_partitions_name_does_not_make_a_split_set_incomplete():
    """The words that a description gives were looked for in it, and a partition's name is part of it."""
    from cdexp.parts import last_parts_missing
    from test_damaged_area import _gpt

    held = Image(bytes(_gpt(sectors=8192, parts=((0, 2048, 6143, "runs past the end of the disk"),))))
    held.cdexp_next_part = "disk.img.003"
    assert any("past the end of the disk" in v.description for v in disk.volumes(held))
    assert last_parts_missing(held) is None
