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
    "udf": "optical-udf.img.gz", "qnx": "qnx6-le.bin.gz", "erofs": "erofs-chunked.img.gz", "cramfs": "cramfs-be.img.xz", "iso9660": "optical-xorriso.iso.gz",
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


@pytest.mark.parametrize("name", ["ufs2.img.gz", "cramfs.img.xz", "kernel-xfs-v4.img.xz", "qnx6-be.bin.gz"])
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


@pytest.mark.parametrize("kind", [k for k in ownsize.SIZES if k not in ("ufs", "f2fs", "reiserfs", "udf", "qnx")])
def test_a_start_that_is_not_there_gives_no_size(kind):
    """The volume can have been opened by a copy of its start."""
    for data in (b"", bytes(100_000), b"\xff" * 100_000):
        assert ownsize.SIZES[kind](io.BytesIO(data), None) is None


def _wrong_size(kind: str) -> bytes:
    """A whole volume whose first header has its signature and a size far too large, and a sound copy."""
    from test_ntfs_boot_copy import _with_copy

    if kind == "hfs":
        data = bytearray(_image("hfs-finder.img.gz"))
        struct.pack_into(">I", data, 1024 + 40, 0xFFFFFFFF)         # the block size
    elif kind == "ntfs":
        data = _with_copy()
        struct.pack_into("<QQ", data, 0x28, 1 << 40, 1 << 39)       # the sectors, and where $MFT is
    else:
        data = bytearray(_image(IMAGES[kind]))
        data[:512] = _with_copy()[:512]                             # another file system's, of more than is here
        struct.pack_into("<QQ", data, 0x28, 1 << 40, 1 << 39)
    return bytes(data)


@pytest.mark.parametrize("kind", ["hfs", "ntfs"])
def test_a_volume_opened_by_a_copy_has_the_copys_size(kind):
    """Codex's finding of 2026-12-28 (HFS+): the size was read from the header that had been refused."""
    vol = disk.volumes(Image(_wrong_size(kind)))[0]
    assert vol.fs_type == kind and "opened by the copy" in vol.trouble
    assert vol.missing_bytes is None and SAID not in vol.description


@pytest.mark.parametrize("kind, place", [("hfs", 1024), ("ntfs", 0), ("fat", 0), ("exfat", 0)])
def test_the_copys_size_is_what_is_compared(kind, place):
    """Each kind that a copy opens: one that says more than is here is still said."""
    from types import SimpleNamespace as Made

    data = _wrong_size(kind)
    sound = _with_copy_of(kind)
    fh = Image(data)
    fh.cdexp_boot = (len(data), sound, 1024) if kind == "hfs" else (len(data), sound)
    said = ownsize.SIZES[kind](io.BytesIO(bytes(place) + sound), None)
    assert ownsize.missing(Made(fs_type=kind, fs=None, fh=fh, size=said)) is None
    assert ownsize.missing(Made(fs_type=kind, fs=None, fh=fh, size=said - 4096)) == 4096


def _with_copy_of(kind: str) -> bytes:
    data = _image(IMAGES[kind])
    return data[1024:1536] if kind == "hfs" else data[:512]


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


@pytest.mark.parametrize("name", ["qnx6-le", "qnx6-be"])
@pytest.mark.parametrize("left", [0, 100])
def test_a_qnx6_volume_without_its_second_superblock_is_opened(name, left):
    """It lies at the end, so an image that was cut short was not opened at all: "not readable yet: ", and no reason."""
    from cdexp.qnxfs import EARLIER

    data = _image(f"{name}.bin.gz")
    whole = disk.volumes(Image(data))[0]
    second = data.rfind(struct.pack("<I" if name.endswith("le") else ">I", 0x68191122))
    assert len(data) // 2 < second and whole.missing_bytes is None
    cut = disk.volumes(Image(data[:second + left]))[0]
    assert cut.fs_type == "qnx" and cut.missing_bytes == 512 - left, cut.description
    assert f"its second superblock was not found: the first is read, {EARLIER}" in " ".join(cut.fs.problems)
    # the first is the older one here: the snapshot before the files were written, and the note says so
    assert [e.path for e in cut.fs.entries()] == ["/.boot"] and len(list(whole.fs.entries())) == 8


def test_a_qnx4_volume_has_no_size_to_compare():
    data = _image("qnx4.bin.gz")
    for held in (data, data[:len(data) * 6 // 10 // 512 * 512]):
        volume = disk.volumes(Image(held))[0]
        assert volume.fs_type == "qnx" and volume.missing_bytes is None


def test_a_udf_partitions_end_counts_from_the_discs_start():
    data = _image("optical-udf.img.gz")
    at = next(n * 2048 for n in range(len(data) // 2048) if data[n * 2048:n * 2048 + 2] == b"\x05\x00"
              and data[n * 2048 + 25:n * 2048 + 30] == b"+NSR0")          # its Partition Descriptor
    start, length = struct.unpack_from("<II", data, at + 188)
    volume = next(v for v in disk.volumes(Image(data)) if v.fs_type == "udf")
    assert start and volume.fs.size == (start + length) * 2048 <= len(data)


def test_a_write_once_discs_partition_is_not_taken_for_its_size():
    """It is as long as the disc, written or not."""
    data = _image("optical-vat.img.gz")
    found = [v for v in disk.volumes(Image(data)) if v.fs_type == "udf"]
    assert found and all(v.missing_bytes is None and v.fs.size == 0 for v in found)


def _checked(path, capsys) -> str:
    cli.main(["check-disk", str(path)])
    return " ".join(capsys.readouterr().out.split())


def test_check_disk_says_that_an_image_is_cut_short(tmp_path, env, capsys):  # noqa: F811
    from test_damaged_area import _gpt

    said = "the image is cut short, most likely (a copy that stopped), or a size on it is wrong: volume 0 goes on past its end"
    data = _image("ext2-full-directory.img.gz")
    partition = bytes(_gpt(sectors=8192, parts=((0, 2048, 6143, "one"),)))
    for name, held, short in (("whole", data, 0), ("cut", data[:600 * 1024], 1), ("disk", partition, 0),
                              ("cut-disk", partition[:2 << 20], 1)):
        (tmp_path / f"{name}.img").write_bytes(held)
        assert (said in _checked(tmp_path / f"{name}.img", capsys)) == short, name


def test_a_partition_made_smaller_than_its_file_system_is_no_image_cut_short(tmp_path, env, capsys):  # noqa: F811
    from test_damaged_area import _gpt

    data = _gpt(sectors=8192, parts=((0, 2048, 3047, "one"),))
    held = _image("ext2-full-directory.img.gz")
    data[1 << 20:(1 << 20) + len(held)] = held
    (tmp_path / "small.img").write_bytes(data)
    volume = disk.volumes(Image(bytes(data)))[0]
    assert volume.missing_bytes == len(held) - 1000 * 512
    assert "cut short" not in _checked(tmp_path / "small.img", capsys)
