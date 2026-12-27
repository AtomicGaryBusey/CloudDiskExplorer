"""An unpartitioned disk that starts with a volume and with something else: a tar's header in the bytes ext4 does not
use, an old CD image's descriptors at 32 KiB of a FAT, F2FS or Btrfs disk. The other thing was listed as the disk, and
nothing said of the file system there (the project lead's request, 2026-12-23). Both are listed now
(cdexp/archive/start.py), and what cannot be told is said.

The volumes are the committed fixtures; what is written over them lies only in bytes they do not use: those their format
leaves free, or blocks that are zero and no part of them. test_a_real_mkfs_over_an_iso has the leftovers a mkfs leaves."""

import errno
import gzip
import io
import json
import shutil
import struct
import subprocess
import tarfile
import zipfile
from pathlib import Path

import pytest

import fixturecopy
from cdexp import cli, disk as diskmod
from cdexp.archive import start
from cdexp.blob import RemoteError
from cdexp.gui.state import DiskState
from test_zip_end import _command, _index_kind, _ls, _raw, _rows, env  # noqa: F401 (env is a fixture)

FIXTURES = Path(__file__).parent / "fixtures"
K = 1024
CANNOT_TELL = "cdexp cannot tell which"
ISO = gzip.decompress((FIXTURES / "optical-xorriso.iso.gz").read_bytes())


def _tar() -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        info = tarfile.TarInfo("inside.txt")
        info.size = 10
        tar.addfile(info, io.BytesIO(b"in the tar"))
    return out.getvalue()


def _zipped(more: int = 0) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("inside.txt", b"in the zip" + bytes(more))
    return out.getvalue()


def _skippable() -> bytes:
    """What pzstd and the seekable format write before a frame: a skippable frame, then one Zstandard frame."""
    frame = (FIXTURES / "archives" / "notes.txt.zst").read_bytes()
    return b"\x50\x2a\x4d\x18" + struct.pack("<II", 4, len(frame)) + frame


STARTS = {
    "tar": lambda: _tar(), "gzip": lambda: gzip.compress(b"an old file\n"), "zstd": _skippable,
    "bzip2": lambda: (FIXTURES / "archives" / "pax.tar.bz2").read_bytes(),
    "xz": lambda: (FIXTURES / "archives" / "pax.tar.xz").read_bytes(),
    "7z": lambda: (FIXTURES / "archives" / "copy.7z").read_bytes(),
    "wim": lambda: tarfile.open(FIXTURES / "wim-dism.tar.xz").extractfile("max.wim").read(),
    "cab": lambda: (FIXTURES / "archives" / "stored.cab").read_bytes(), "zip": _zipped}


def _over(source: Path, data: bytes, at: int = 0, upto: int | None = None) -> Path:
    """A copy of `source` with `data` written from `at`, no further than `upto`."""
    out = source.with_name("over.img")
    fixturecopy.copy(source, out)
    with open(out, "r+b") as fh:
        fh.seek(at)
        fh.write(data if upto is None else data[:upto - at])
    return out


def _iso_over(source: Path) -> Path:
    """An ISO's sectors from 16 on, where `source` holds zeros: as a format over a disk that held a CD image leaves
    them. The test fails here if they do not all fit."""
    held = source.read_bytes()[32 * K:len(ISO)]
    assert not any(held), "the ISO would be written over the file system"
    return _over(source, ISO[32 * K:], 32 * K)


def _same_but_for(before: list, after: list, extra: list[tuple], said: str) -> None:
    """The volumes are those of the disk without the leftover, first and with their labels, places and types, and then
    `extra` (label, type); the first one's description says so."""
    assert [r[:-1] for r in after[:len(before)]] == [r[:-1] for r in before]
    assert [(r[0], r[1]) for r in after[len(before):]] == extra
    assert after[0][-1].startswith(before[0][-1]) and said in after[0][-1]


# -- an archive at the first byte ----------------------------------------------------------------------------------------

@pytest.mark.parametrize("kind", list(STARTS))
def test_an_archives_start_does_not_hide_an_ext4(env, kind):
    plain = _raw(env, "linux-ext4.img.gz")
    rows = _rows(_over(plain, STARTS[kind](), upto=K))
    _same_but_for(_rows(plain), rows, [(f"0:{kind}", rows[-1][1])], f"volume 0:{kind}")
    assert CANNOT_TELL in rows[0][-1]


@pytest.mark.parametrize("name,free", [
    ("btrfs-plain.img.gz", 64 * K), ("reiserfs-3.6.img.gz", 64 * K), ("f2fs-default.img.gz", K), ("ufs1.img.gz", 8 * K),
    ("erofs-plain.img.gz", K), ("qnx6-le.bin.gz", 8 * K), ("vmfs6.bin.gz", 64 * K), ("md/fs-raid1-0.img.gz", 4 * K),
    ("md/fs-raid5-0.img.gz", 4 * K), ("lvm.bin.gz", 512), ("zfs/tank12-e1.img.xz", 8 * K)])
def test_a_tar_does_not_hide_other_volumes(env, name, free):
    """`free`: the bytes the format leaves unused at its start."""
    plain = _raw(env, name)
    before = _rows(plain)
    _same_but_for(before, _rows(_over(plain, _tar(), upto=free)), [("0:tar", "archive")], "volume 0:tar")


def test_a_swap_area_is_not_hidden(env):
    data = bytearray(1 << 20)
    data[4086:4096] = b"SWAPSPACE2"
    struct.pack_into("<II", data, 1024, 1, 255)
    (env / "raw.img").write_bytes(data)
    rows = _rows(_over(env / "raw.img", _tar(), upto=K))
    assert [(r[0], r[1]) for r in rows] == [("0", None), ("0:tar", "archive")]
    assert diskmod.describe_swap(io.BytesIO(bytes(data)))


def test_both_open_and_info_says_so(env, capsysbinary):
    over = str(_over(_raw(env, "btrfs-plain.img.gz"), _tar(), upto=64 * K))
    assert _command(capsysbinary, "cat", over, "-v", "0:tar", "/inside.txt") == b"in the tar"
    chosen = _command(capsysbinary, "ls", over, "/")
    assert chosen and b"inside.txt" not in chosen           # without -v: the file system
    out = _command(capsysbinary, "info", over).decode()
    assert "\nimage:" not in out and "[0:tar]" in out and "volume 0:tar" in out
    disk = cli.open_any(over)
    layout = DiskState("t", over, disk).layout()
    disk.close()
    assert layout["image"] is None and [(v["label"], v["fs_type"]) for v in layout["volumes"]] == [
        ("0", "btrfs"), ("0:tar", "archive")]


def test_a_locked_volume_is_not_passed_over_for_the_iso(env):
    data = bytearray(4 << 20)
    data[3:11] = b"-FVE-FS-"
    data[32 * K:len(ISO)] = ISO[32 * K:]
    (env / "raw.img").write_bytes(data)
    disk = cli.open_any(str(env / "raw.img"))
    vol = diskmod.get_volume(disk, "auto")
    assert (vol.label, vol.encryption, vol.unlocked) == ("0", "bitlocker", False)
    disk.close()


def test_an_index_of_the_tar_is_not_the_file_systems(env, capsys, monkeypatch):
    over = str(_over(_raw(env, "btrfs-plain.img.gz"), _tar(), upto=64 * K))
    with monkeypatch.context() as m:        # as builds before gave it: the tar, whatever else is there
        m.setattr(start, "volume_under", lambda _fh, udf=True: None)
        assert "inside.txt" in _ls(capsys, over)
    assert _index_kind(env) == "archive"
    assert "inside.txt" not in _ls(capsys, over) and _index_kind(env) == "btrfs"


def test_a_signature_no_reader_opens_beside_an_archive(env):
    """The archive stays the volume, and what the signature could mean is said."""
    data = bytearray(1 << 20)
    data[:1024] = _tar()[:1024]
    struct.pack_into("<II", data, 1024, 64, 256)
    struct.pack_into("<HH", data, 1024 + 56, 0xEF53, 1)
    (env / "x.img").write_bytes(data)
    (row,) = _rows(env / "x.img")
    assert row[:2] == ("0", "archive") and "recognised by its superblock" in row[-1] and CANNOT_TELL in row[-1]


@pytest.mark.parametrize("name", ["gnu.tar", "ustar.tar", "pax.tar.gz", "pax.tar.bz2", "pax.tar.xz", "basic.zip", "solid.7z",
                                  "stored.cab", "notes.txt.zst"])
def test_archives_themselves_are_as_they_were(name):
    (row,) = _rows(FIXTURES / "archives" / name)
    assert row[:3] == ("0", "archive", 0) and CANNOT_TELL not in row[-1]


def test_a_zip_at_the_end_is_found_beside_a_tar_at_the_start(env):
    over = _over(_raw(env, "linux-ext4.img.gz"), _tar(), upto=K)
    with open(over, "r+b") as fh:
        fh.seek(-8192, io.SEEK_END)
        fh.write(_zipped())
    assert [(r[0], r[1]) for r in _rows(over)] == [("0", "ext"), ("0:tar", "archive"), ("0:zip", "archive")]


def test_an_amiga_partition_table_does_not_hide_btrfs(env):
    fixturecopy.unpack(FIXTURES / "retro" / "rdb.hdf.gz", env / "rdb.hdf")
    amiga = (env / "rdb.hdf").read_bytes()
    assert [r[0] for r in _rows(env / "rdb.hdf")] == ["0", "1"]
    plain = _raw(env, "btrfs-plain.img.gz")
    rows = _rows(_over(plain, amiga, upto=64 * K))
    assert rows[0][:2] == ("0", "btrfs") and "Amiga Rigid Disk Block" in rows[0][-1]
    assert rows[1][0] == "0:rdb0"


# -- optical descriptors at 32 KiB ------------------------------------------------------------------------------------------

TREES = [("iso", "iso9660"), ("iso:joliet", "iso9660"), ("iso:iso9660", "iso9660")]


def _fat32_as_windows_makes_it(env) -> Path:
    """Its reserved area runs to where the data is aligned, thousands of sectors: the FAT32 fixture's, moved."""
    fixturecopy.unpack(FIXTURES / "fat32-names.img.gz", env / "fat.img")
    disk = cli.open_any(str(env / "fat.img"))
    part = next(v for v in diskmod.volumes(disk) if v.fs_type == "fat")
    part.fh.seek(0)
    data = part.fh.read(part.size)
    disk.close()
    reserved, = struct.unpack_from("<H", data, 14)
    more = 4096
    boot = bytearray(data[:512])
    struct.pack_into("<H", boot, 14, reserved + more)
    struct.pack_into("<I", boot, 32, struct.unpack_from("<I", boot, 32)[0] + more)
    (env / "raw.img").write_bytes(bytes(boot) + data[512:reserved * 512] + bytes(more * 512) + data[reserved * 512:])
    return env / "raw.img"


def test_an_old_iso_does_not_hide_a_fat32(env):
    plain = _fat32_as_windows_makes_it(env)
    before = _rows(plain)
    assert before[0][1] == "fat"
    _same_but_for(before, _rows(_iso_over(plain)), TREES, "volumes iso, iso:joliet, iso:iso9660")


def test_the_iso_opens_beside_it_and_the_fat_is_chosen(env, capsysbinary):
    plain = _fat32_as_windows_makes_it(env)
    listed = _command(capsysbinary, "ls", str(plain), "/")
    over = str(_iso_over(plain))
    assert _command(capsysbinary, "ls", over, "/") == listed
    (env / "cd.iso").write_bytes(ISO)
    assert _command(capsysbinary, "ls", over, "-v", "iso", "/") == _command(capsysbinary, "ls", str(env / "cd.iso"), "/")


@pytest.mark.parametrize("name,free", [("btrfs-plain.img.gz", 64 * K), ("reiserfs-3.6.img.gz", 64 * K)])
def test_descriptors_whose_trees_are_gone_are_said(env, name, free):
    """Btrfs and ReiserFS begin at 64 KiB: the descriptors stay, the folders are written over."""
    plain = _raw(env, name)
    disc = bytearray(ISO)
    at, = struct.unpack_from("<I", disc, 32 * K + 158)          # the root directory, wherever this disc has it
    disc[at * 2048:] = bytes(len(disc) - at * 2048)
    _same_but_for(_rows(plain), _rows(_over(plain, bytes(disc[32 * K:]), 32 * K, free)), [],
                  "an optical image's descriptors are at byte 32768 too")


def _udf_over(plain: Path) -> Path:
    """UDF's volume recognition sequence and what follows it, in a disk whose own structures it does not touch."""
    udf = gzip.decompress((FIXTURES / "optical-udf.img.gz").read_bytes())
    return _over(plain, udf[32 * K:], 32 * K)


def test_a_udf_does_not_take_the_place_of_a_swap_area(env):
    """What is no file system itself: UDF's reader accepts the whole disk, so volume 0 was both."""
    data = bytearray(8 << 20)
    data[4086:4096] = b"SWAPSPACE2"
    struct.pack_into("<II", data, 1024, 1, 255)
    (env / "raw.img").write_bytes(data)
    rows = _rows(_udf_over(env / "raw.img"))
    assert [(r[0], r[1]) for r in rows] == [("0", None), ("iso", "udf")]


def test_a_btrfs_with_udf_around_it(env):
    """UDF has no structure of its own at 64 KiB, so both open: in a partition too, where only one can be listed."""
    udf = bytearray(gzip.decompress((FIXTURES / "optical-udf.img.gz").read_bytes()))
    plain = _raw(env, "btrfs-plain.img.gz")
    btrfs = plain.read_bytes()
    used = [n for n in range(0, len(udf), 4096) if any(udf[n:n + 4096])]
    if any(any(btrfs[n:n + 4096]) for n in used):
        pytest.skip("the two fixtures use the same blocks")
    data = bytearray(btrfs)
    for n in used:
        data[n:n + 4096] = udf[n:n + 4096]
    fh = io.BytesIO(bytes(data))
    assert diskmod.detect_filesystem(fh)[0] == "btrfs" and fh.cdexp_also_udf


def test_a_real_mkfs_over_an_iso(env):
    """ext4 without a resize inode leaves 32 KiB as it was: the ISO an earlier use wrote is whole."""
    mkfs = shutil.which("mkfs.ext4")
    if not mkfs:
        pytest.skip("no mkfs.ext4")
    path = env / "stick.img"
    with open(path, "wb") as fh:
        fh.write(ISO)
        fh.truncate(256 << 20)
    subprocess.run([mkfs, "-q", "-F", "-b", "4096", "-O", "^resize_inode", "-E",
                    "nodiscard,lazy_itable_init=1,lazy_journal_init=1", str(path)], check=True, capture_output=True)
    with open(path, "rb") as fh:
        fh.seek(32 * K + 1)
        left = fh.read(5)
    if left != b"CD001":
        pytest.skip("this mkfs.ext4 wipes it")
    rows = _rows(path)
    assert rows[0][:2] == ("0", "ext") and [r[0] for r in rows[1:]][:1] == ["iso"]


@pytest.mark.parametrize("was,kept", [("iso9660", False), (None, True)])
def test_types_and_indexes_of_an_earlier_build(env, range_server, was, kept):
    """The ISO was volume 0 of a disk that starts with a swap area: its type in volumes.json, and its index."""
    from cdexp import index

    data = bytearray(4 << 20)
    data[32 * K:len(ISO)] = ISO[32 * K:]
    data[4086:4096] = b"SWAPSPACE2"
    struct.pack_into("<II", data, 1024, 1, 255)
    (env / "x.img").write_bytes(data)
    disk = cli.open_any(range_server(env / "x.img"))
    cache = diskmod._layout_cache(disk)
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text(json.dumps({"0": was}), encoding="utf-8")
    with pytest.raises(KeyError, match="no volume with a recognized filesystem"):
        diskmod.get_volume(disk, "auto")
    volume = diskmod.volumes(disk)[0]
    assert volume.label == "0" and index.other_kind({"fs_type": was}, volume) is not kept
    disk.close()


def test_the_gui_takes_a_discs_index_for_its_own(env, capsys):
    (env / "cd.iso").write_bytes(ISO)
    _ls(capsys, str(env / "cd.iso"))
    disk = cli.open_any(str(env / "cd.iso"))
    rows = DiskState("t", str(env / "cd.iso"), disk).layout()["volumes"]
    disk.close()
    assert (rows[0]["fs_type"], rows[0]["indexed"]) == ("iso9660", True)


# -- discs that are two things on purpose --------------------------------------------------------------------------------

def test_optical_discs_are_as_they_were(env):
    for name, labels in (("optical-xorriso.iso.gz", ["0", "0:joliet", "0:iso9660"]),
                         ("optical-mac.iso.gz", ["0", "0:joliet", "0:rockridge", "0:iso9660"]),
                         ("optical-udf.img.gz", ["0"]), ("optical-macfork.iso.gz", ["0"]),
                         ("optical-sparable.img.gz", ["0"]), ("optical-vat.img.gz", ["0"])):
        rows = _rows(_raw(env, name))
        assert [r[0] for r in rows] == labels, name
        assert all(r[-1].endswith("tree of the optical image") for r in rows), name


def _hfs() -> bytes:
    disk = cli.open_any(str(FIXTURES / "dmg-hfs-zlib.dmg"))
    part = next(v for v in diskmod.volumes(disk) if v.fs_type == "hfs")
    part.fh.seek(0)
    data = part.fh.read(part.size)
    disk.close()
    return data


def test_a_disc_for_macs_and_pcs_keeps_its_labels(env):
    """HFS+ at 1 KiB and ISO 9660 at 32 KiB: the trees keep volume 0, and the HFS+, which nothing named, is listed."""
    pytest.importorskip("pyfshfs")
    hfs = bytearray(_hfs())
    for at in range(32 * K, len(ISO), 2048):
        if not any(hfs[at:at + 2048]):              # the disc's files are the same bytes in both; its folders matter here
            hfs[at:at + 2048] = ISO[at:at + 2048].ljust(2048, b"\0")
    (env / "raw.img").write_bytes(hfs)
    rows = _rows(env / "raw.img")
    assert [(r[0], r[1]) for r in rows] == [("0", "iso9660"), ("0:joliet", "iso9660"), ("0:iso9660", "iso9660"),
                                           ("0:fs", "hfs")]
    assert "0:fs: HFS+ file system" in rows[0][-1] and CANNOT_TELL in rows[0][-1]
    disk = cli.open_any(str(env / "raw.img"))
    assert diskmod.get_volume(disk, "auto").label == "0"
    disk.close()


def test_a_file_system_only_its_signature_is_left_of(env):
    """A disc's image over an old ext4: volume 0 stays the disc, and the signature is said."""
    data = bytearray(ISO)
    struct.pack_into("<II", data, 1024, 64, 256)
    struct.pack_into("<HH", data, 1024 + 56, 0xEF53, 1)
    (env / "x.iso").write_bytes(data)
    rows = _rows(env / "x.iso")
    assert [r[0] for r in rows] == ["0", "0:joliet", "0:iso9660", "0:fs"] and rows[0][1] == "iso9660"
    assert "recognised by its superblock" in rows[0][-1] and rows[-1][1] is None


def test_an_archive_at_the_start_of_a_disc(env):
    """In the 32 KiB ISO 9660 leaves to others. Where the disc's folders are gone, the archive is what can be read."""
    data = bytearray(ISO)
    old = _tar()
    data[:len(old)] = old
    (env / "x.iso").write_bytes(data)
    rows = _rows(env / "x.iso")
    assert [r[0] for r in rows] == ["0", "0:joliet", "0:iso9660", "0:tar"] and "volume 0:tar" in rows[0][-1]
    disk = cli.open_any(str(env / "x.iso"))
    assert cli.image_format(disk) is None
    disk.close()
    data[36 * K:] = bytes(len(data) - 36 * K)
    (env / "x.iso").write_bytes(data)
    (row,) = _rows(env / "x.iso")
    assert row[:2] == ("0", "archive") and "its trees cannot be read" in row[-1]


# -- a GPT whose disk's start was written over -----------------------------------------------------------------------------

def _gpt_disk(size: int = 4 << 20) -> bytes:
    """A disk with one partition and both copies of its GPT (UEFI 2.10, 5.3)."""
    import uuid
    import zlib

    last = size // 512 - 1
    entries = bytearray(128 * 128)
    entries[:16] = uuid.UUID("0fc63daf-8483-4772-8e79-3d69d8477de4").bytes_le
    entries[16:32] = bytes(range(16))
    struct.pack_into("<QQ", entries, 32, 2048, last - 34)

    def header(here: int, other: int, table: int) -> bytes:
        raw = bytearray(struct.pack("<8sIIIIQQQQ16sQIII", b"EFI PART", 0x10000, 92, 0, 0, here, other, 34, last - 33,
                                    bytes(16), table, 128, 128, zlib.crc32(entries)))
        struct.pack_into("<I", raw, 16, zlib.crc32(raw))
        return bytes(raw).ljust(512, b"\0")

    disk = bytearray(size)
    disk[450] = 0xEE
    struct.pack_into("<II", disk, 454, 1, last)
    disk[510:512] = b"\x55\xaa"
    disk[512:1024] = header(1, last, 2)
    disk[1024:1024 + len(entries)] = entries
    disk[(last - 32) * 512:last * 512] = entries
    disk[last * 512:] = header(last, 1, last - 32)
    return bytes(disk)


@pytest.mark.parametrize("kind", list(STARTS))
def test_a_gpt_behind_an_archive_is_said(env, kind):
    (env / "raw.img").write_bytes(_gpt_disk())
    assert _rows(env / "raw.img")[0][2] == 1 << 20
    data = STARTS[kind]()
    rows = _rows(_over(env / "raw.img", data.ljust(20 * K, b"\0")))
    assert rows[0][0] == "0" and rows[0][4] == f"archive:{kind}"
    assert "a GPT lists 1 partitions" in rows[0][-1] and "the first starts at byte 1048576" in rows[0][-1]


def test_a_gpt_behind_a_discs_image_is_said(env):
    (env / "raw.img").write_bytes(_gpt_disk(8 << 20))
    rows = _rows(_over(env / "raw.img", ISO))
    assert [r[0] for r in rows] == ["0", "0:joliet", "0:iso9660"] and "a GPT lists 1 partitions" in rows[0][-1]


def test_a_gpt_inside_an_archives_member_is_not_the_disks(env):
    """A tar of a partitioned disk's image, and one of its saved GPT, which lies at the tar's own second sector."""
    disk = _gpt_disk()
    for data in (disk, disk[512:34 * 512]):
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w") as tar:
            info = tarfile.TarInfo("saved.bin")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        (env / "x.tar").write_bytes(out.getvalue())
        (row,) = _rows(env / "x.tar")
        assert row[-1] == "tar archive"


# -- a disk image's first bytes ------------------------------------------------------------------------------------------------

HEADS = {"a VHDX": b"vhdxfile", "an E01": b"EVF\x09\x0d\x0a\xff\0\1", "a qcow image": b"QFI\xfb" + struct.pack(">I", 2),
         "an AFF image": b"AFF10\r\n\0", "a VMDK": b"KDMV\1\0\0\0", "a VMDK descriptor": b"# Disk DescriptorFile\n",
         "an Apple sparse image": b"sprs", "an encrypted Apple disk image": b"encrcdsa\0\0\0\2",
         "an Apple Encrypted Archive": b"AEA1", "a VHD Set": b"vhdsetv1", "an AD1": b"ADSEGMENTEDFILE\0",
         "a VDI": b"<<< Old disk >>>\n".ljust(64, b"\0") + struct.pack("<I", 0xBEDA107F),
         "a dynamic VHD": b"conectix", "a floppy image": b"\x0e\x0f\0\x09\0\1\0\0\0\x4f"}


@pytest.mark.parametrize("name", list(HEADS))
def test_a_disk_images_first_bytes_do_not_hide_an_ext4(env, capsys, name):
    """The disk was refused, or opened as an image of nothing."""
    plain = _raw(env, "linux-ext4.img.gz")
    before = _rows(plain)
    over = _over(plain, HEADS[name].ljust(K, b"\0"))
    assert _rows(over) == before
    cli.main(["info", str(over)])
    out = capsys.readouterr().out
    assert f"image:    the disk starts with the first bytes of {name}" in out
    assert "ext2, ext3 or ext4 file system" in out


def test_a_damaged_disk_image_is_said_to_be_one_still(env):
    """Nothing else known at its start: the magic is all there is to go by."""
    (env / "x.img").write_bytes(HEADS["a VHDX"].ljust(1 << 20, b"\0"))
    with pytest.raises(SystemExit, match="VHDX: "):
        cli.open_any(str(env / "x.img"))


def test_an_array_members_first_bytes(env):
    """md: opens its members as the disks inside images; this one is no image."""
    plain = _raw(env, "md/fs-raid1-0.img.gz")
    over = _over(plain, HEADS["a VHDX"].ljust(4 * K, b"\0"))
    disk = cli.open_any(f"md:{over}")
    assert diskmod.volumes(disk)[0].fs_type == "ext"
    disk.close()


def test_what_is_asked_only_when_something_else_was_found(env, monkeypatch):
    """Over a remote disk each probe is a request."""
    def asked(*_args, **_kwargs):
        raise AssertionError("probed")

    monkeypatch.setattr(start, "volume_under", asked)
    assert _rows(_raw(env, "linux-ext4.img.gz"))[0][1] == "ext"
    assert _rows(FIXTURES / "archives" / "basic.zip")[0][1] == "archive"


def test_starts_cut_short_or_filled_with_ones():
    for data in (b"", b"\0", b"\xff" * 70000, b"NXSB" * 20000, b"\xfc\x4e\x2b\xa9" * 20000, bytes(70000)):
        start.volume_under(io.BytesIO(data))
        assert start.container_head(io.BytesIO(data)) is None
    for head in HEADS.values():
        for cut in range(0, len(head) + 1):
            start.head_over_volume(io.BytesIO(head[:cut]))


# -- a source that does not answer ---------------------------------------------------------------------------------------

class _Unanswered(io.BytesIO):
    """A disk whose `at`th read fails as a remote one does, once; `at` None: none, and `reads` counts them."""

    def __init__(self, data: bytes, at: int | None = None):
        super().__init__(data)
        self.size, self.at, self.reads = len(data), at, 0

    def read(self, n=-1):
        self.reads += 1
        if self.reads == self.at:
            raise RemoteError("the disk's source did not answer")
        return super().read(n)


def _fails_out(data: bytes, ask, disk=_Unanswered) -> int:
    """`ask(disk)` raises RemoteError whichever of its reads fails; how many there are."""
    whole = disk(data)
    ask(whole)
    for at in range(1, whole.reads + 1):
        try:
            said = ask(disk(data, at))
        except RemoteError:
            continue
        pytest.fail(f"read {at} of {whole.reads} failed, and the answer was {said!r}")
    return whole.reads


def _swap() -> bytes:
    data = bytearray(1 << 20)
    data[4086:4096] = b"SWAPSPACE2"
    struct.pack_into("<II", data, 1024, 1, 255)
    return bytes(data)


@pytest.mark.parametrize("what", ["nothing", "swap", "lvm", "md", "btrfs", "zfs", "a zip"])
def test_a_failed_read_is_never_a_no(env, what):
    """Every reader's recognition takes an error for "not mine"; asked over a source that did not answer, that listed
    the archive and hid the volume."""
    data = {"nothing": lambda: bytes(1 << 20), "swap": _swap, "a zip": lambda: bytes(4096) + _zipped()}.get(
        what, lambda: _raw(env, {"lvm": "lvm.bin.gz", "md": "md/fs-raid1-0.img.gz", "btrfs": "btrfs-plain.img.gz",
                                 "zfs": "zfs/tank12-e1.img.xz"}[what]).read_bytes()[:16 << 20])()
    assert _fails_out(data, start.volume_under) > 3
    _fails_out(data, lambda fh: start.volume_under(fh, udf=False))
    _fails_out(data, lambda fh: start.archive_beside(fh, "tar"))
    _fails_out(data, start.whole_zip)
    _fails_out(data, start.container_head)


def test_a_failed_read_of_a_containers_head(env):
    plain = _raw(env, "linux-ext4.img.gz").read_bytes()
    for head in (HEADS["a VHDX"], _zipped()):
        _fails_out(head.ljust(K, b"\0") + plain[K:], start.head_over_volume)


def test_a_failed_read_is_not_a_no_beside_udf(env, monkeypatch):
    """UDF is the volume when no signature is there that wins over it: not when one could not be looked for."""
    from cdexp import udf

    data = _raw(env, "optical-udf.img.gz").read_bytes()
    begun = []

    class Disk(_Unanswered):
        def read(self, n=-1):
            return super().read(n) if begun else io.BytesIO.read(self, n)

    def kind(fh):
        begun.clear()
        return diskmod.detect_filesystem(fh)[0]

    monkeypatch.setattr(udf, "UdfFS", lambda _fh: begun.append(True) or object())
    assert kind(_Unanswered(data)) == "udf"
    assert _fails_out(data, kind, Disk) > 10


def _first_gpt_only() -> bytes:
    """A gzip in sector 0, the first GPT whole, and the second one there but damaged."""
    data = bytearray(gzip.compress(b"x").ljust(512, b"\0") + _gpt_disk()[512:])
    data[-512 + 56] ^= 1
    return bytes(data)


LISTED = {
    "tar over ext4": lambda env: _over(_raw(env, "linux-ext4.img.gz"), _tar(), upto=K),
    "tar over swap": lambda env: _tar()[:K] + _swap()[K:],
    "zip at its end": lambda env: _swap() + _zipped(),
    "ISO over swap": lambda env: _swap()[:32 * K] + ISO[32 * K:] + bytes(1 << 20),
    "tar over GPT": lambda env: _tar().ljust(20 * K, b"\0") + _gpt_disk()[20 * K:],
    "gzip over GPT": lambda env: _first_gpt_only(),
    "tar over an ISO": lambda env: _tar() + ISO[len(_tar()):],
    "ISO": lambda env: ISO, "tar": lambda env: _tar().ljust(200 * K, b"\0"),
    "zip": lambda env: _zipped(200 * K), "nothing": lambda env: bytes(1 << 20)}


@pytest.mark.parametrize("what", list(LISTED))
def test_a_listing_with_a_failed_read_is_none(env, monkeypatch, what):
    """Partition tables, what the disk starts with, what is beside it, and what is inside: each read in turn."""
    data = LISTED[what](env)
    data = data.read_bytes() if isinstance(data, Path) else data
    listed = diskmod.volumes(_Unanswered(data), detect=False)
    assert _fails_out(data, lambda fh: [(v.label, v.description) for v in diskmod.volumes(fh, detect=False)]) > 20
    monkeypatch.setattr(cli, "volumes", lambda *_args, **_kwargs: listed)
    _fails_out(data, cli.image_format)


# -- a start that is damaged ---------------------------------------------------------------------------------------------

class _Damaged(_Unanswered):
    """A disk whose bytes from `bad` to `end` a drive cannot read."""

    def __init__(self, data: bytes, bad: int, end: int):
        super().__init__(data)
        self.bad, self.end = bad, end

    def read(self, n=-1):
        at = self.tell()
        if at < self.end and (n is None or n < 0 or at + n > self.bad):
            raise OSError(errno.EIO, "Input/output error")
        return super().read(n)


NOT_KNOWN = "whether the disk starts with a volume too is not known"


def test_a_gpt_whose_second_copy_is_damaged_is_said():
    said = diskmod.volumes(_Unanswered(_first_gpt_only()), detect=False)[0].description
    assert "a GPT lists 1 partitions" in said and "read from a GPT at byte 512" in said


def test_a_damaged_start_is_not_a_no(env):
    """The ext4's superblock, at byte 1024, cannot be read: the tar is all that can be listed, and that is said."""
    data = _over(_raw(env, "linux-ext4.img.gz"), _tar(), upto=K).read_bytes()
    under = start.volume_under(_Damaged(data, K, 2 * K))
    assert under.unknown and not under.sure and NOT_KNOWN in under.what and "at byte 1024" in under.what
    row = diskmod.volumes(_Damaged(data, K, 2 * K), detect=False)[0]
    assert (row.label, row.tree) == ("0", "archive:tar") and NOT_KNOWN in row.description
    assert "starts with a volume too: " not in row.description


def test_a_damaged_start_under_a_discs_trees(env):
    disk = _Damaged(_swap()[:32 * K] + ISO[32 * K:] + bytes(1 << 20), 3584, 4096)
    rows = diskmod.volumes(disk, detect=False)
    assert [r.label for r in rows] == ["0", "0:joliet", "0:iso9660"] and NOT_KNOWN in rows[0].description


def test_damage_elsewhere_does_not_change_what_is_found(env):
    data = _over(_raw(env, "btrfs-plain.img.gz"), _tar(), upto=64 * K).read_bytes()
    whole = [(v.label, v.tree) for v in diskmod.volumes(_Unanswered(data), detect=False)]
    assert whole == [("0", None), ("0:tar", "archive:tar")]
    assert [(v.label, v.tree) for v in diskmod.volumes(_Damaged(data, 32 * K, 33 * K), detect=False)] == whole


def test_a_disk_image_whose_source_failed_is_not_said_to_be_none(env, monkeypatch):
    """The image is opened from its source again: what failed there can come as any error, or as "not mine"."""
    from cdexp import blob

    over = str(_over(_raw(env, "linux-ext4.img.gz"), HEADS["a VHDX"].ljust(K, b"\0")))

    def failing(*_args, **_kwargs):
        blob.FAILED_REQUESTS.add("x", (0, 1))
        raise cli.ContainerError("VHDX: cannot be read")

    monkeypatch.setattr(cli, "_open_container", failing)
    with pytest.raises(RemoteError, match="not known whether it is one"):
        cli.open_any(over)


# -- marks of containers over a disk that is a disc and was partitioned ------------------------------------------------------

MARKS = {"a pool of Storage Spaces": {0: b"SPACEDB "}, "MD 1.1": {0: b"\xfc\x4e\x2b\xa9\1\0\0\0"},
         "MD 1.2": {4096: b"\xfc\x4e\x2b\xa9\1\0\0\0"}, "LVM": {512: b"LABELONE\1\0\0\0"},
         "LUKS": {0: b"LUKS\xba\xbe\0\1"}, "LUKS 2": {0: b"LUKS\xba\xbe\0\2"}, "BitLocker": {3: b"-FVE-FS-"},
         "ZFS": {131032: struct.pack("<Q", 0x0210DA7AB10C7A11)}, "APFS": {32: b"NXSB"},
         "DDF": {-512: struct.pack(">I", 0xDE11DE11)}, "LDM": {6 * 512: b"PRIVHEAD"}, "swap": {4086: b"SWAPSPACE2"},
         "nothing": {}}


@pytest.mark.parametrize("name", list(MARKS))
def test_a_mark_a_disc_and_a_gpt_copy_are_all_kept(name):
    """Each may be read as the disk's use, or not: the list has the disc and the partitions, or says them."""
    for zipped in (b"", _zipped()):
        for iso in (b"", ISO[32 * K:120000]):
            for gpt in (True, False):
                data = bytearray(_gpt_disk(8 << 20))
                data[:34 * 512] = bytes(34 * 512)
                if not gpt:
                    data[-33 * 512:] = bytes(33 * 512)
                data[32 * K:32 * K + len(iso)] = iso
                if zipped and gpt:                      # in the last 64 KiB, as a file of a partition
                    data[-33 * 512 - len(zipped):-33 * 512] = zipped
                elif zipped:
                    data[-len(zipped):] = zipped
                for at, mark in MARKS[name].items():
                    at = at if at >= 0 else len(data) + at
                    data[at:at + len(mark)] = mark
                found = diskmod.volumes(_Unanswered(bytes(data)))
                case = name, bool(zipped), bool(iso), gpt, [(v.label, v.description) for v in found]
                assert not iso or any(v.tree == "rockridge" for v in found), case
                assert not gpt or name == "DDF" or any(v.offset == 1 << 20 for v in found) or \
                    "a GPT lists 1 partitions" in found[0].description, case
                assert len({v.label for v in found}) == len(found), case
                assert "Spaces" not in name or not gpt or (found[0].label, found[0].offset) == ("0", 0) and \
                    "this is a Storage Spaces member" in found[0].description, case


def test_what_lies_beside_is_listed_after_a_gpt_copys_partitions(monkeypatch):
    """Were volume 0 not taken for anything, its place goes to the partitions, not that of the disc or the ZIP."""
    monkeypatch.setattr(diskmod, "_whole_disk_use", lambda _found: None)
    data = bytearray(_gpt_disk(8 << 20))
    data[:34 * 512] = bytes(34 * 512)
    data[:8] = b"SPACEDB "
    data[32 * K:120000] = ISO[32 * K:120000]
    zipped = _zipped()
    data[-33 * 512 - len(zipped):-33 * 512] = zipped
    found = diskmod.volumes(_Unanswered(bytes(data)))
    assert [(v.label, v.offset) for v in found[:2]] == [("0", 1 << 20), ("iso", 0)]
    assert "an optical image's trees are here too" in found[0].description
    data[32 * K:120000] = bytes(120000 - 32 * K)
    found = diskmod.volumes(_Unanswered(bytes(data)))
    assert [v.label for v in found] == ["0", "0:zip"] and "volume 0:zip" in found[0].description


# -- a volume that only its boot sector's copy opens --------------------------------------------------------------------------

def _copied(kind: str) -> bytes:
    import test_fat_damage
    from test_ntfs_boot_copy import _with_copy

    if kind == "ntfs":
        return bytes(_with_copy())
    data = bytes(test_fat_damage._fat32() if kind == "fat" else test_fat_damage._image("exfat"))
    return data[struct.unpack_from("<I", data, 454)[0] * 512:] if kind == "fat" else data


@pytest.mark.parametrize("kind", ["ntfs", "fat", "exfat"])
def test_a_leftover_in_sector_0_of_a_volume_with_a_copy(env, kind, capsys):
    """Its boot sector gone, the volume can be what an archive was put over, or what the disk held before a later use.
    It is volume 0 either way, a whole archive or the start of one is beside it, and the note says both."""
    from test_archive_forms import _lines, _pyzip

    data, zipped = _copied(kind), _pyzip({"a.txt": _lines(40)})
    assert len(zipped) <= 512
    for head, wanted in ((_tar()[:512], [("0", kind), ("0:tar", "archive")]),
                         (zipped, [("0", kind), ("0:zip", "archive")]),
                         (zipped[:250], [("0", kind), ("0:zip", "archive")]),
                         (HEADS["a VHDX"], [("0", kind)]), (HEADS["a qcow image"], [("0", kind)]),
                         (b"", [("0", kind)])):
        image = env / "raw.img"
        image.write_bytes(head.ljust(512, b"\0") + data[512:])
        rows = _rows(image)
        assert [row[:2] for row in rows] == wanted, head[:8]
        assert "opened by the copy of" in rows[0][-1] and "this is what it held before" in rows[0][-1]
        found = diskmod.volumes(_Unanswered(image.read_bytes()))
        assert ("a whole zip archive lies over its start: volume 0:zip" in (found[0].trouble or "")) == (head == zipped)
        assert ("archive lies over its start" in found[0].trouble) == (len(wanted) == 2)
        capsys.readouterr()
        cli.main(["ls", str(image)])                    # no -v: the volume, and its note with it
        shown = capsys.readouterr()
        assert "a.txt" not in shown.out.split() and found[0].trouble in " ".join(shown.err.split()), shown.err


@pytest.mark.parametrize("kind", ["tar", "gzip"])
def test_a_leftover_copy_at_the_end_is_not_the_volume(env, kind):
    """The other way round: an ext4 made where an NTFS volume was, whose copy is still at the end."""
    data = bytearray(_copied("ntfs"))
    new = gzip.decompress((FIXTURES / "linux-ext4.img.gz").read_bytes())
    data[:len(new)] = new
    data[:1024] = STARTS[kind]()[:1024].ljust(1024, b"\0")
    (env / "raw.img").write_bytes(data)
    assert [row[:2] for row in _rows(env / "raw.img")] == [("0", "ext"), (f"0:{kind}", "archive")]
