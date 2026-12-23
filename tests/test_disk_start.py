"""An unpartitioned disk that starts with a volume and with something else: a tar's header in the bytes ext4 does not
use, an old CD image's descriptors at 32 KiB of a FAT, F2FS or Btrfs disk. The other thing was listed as the disk, and
nothing said of the file system there (the project lead's request, 2026-12-23). Both are listed now
(cdexp/archive/start.py), and what cannot be told is said.

The volumes are the committed fixtures; what is written over them lies only in bytes they do not use: those their format
leaves free, or blocks that are zero and no part of them. test_a_real_mkfs_over_an_iso has the leftovers a mkfs leaves."""

import gzip
import io
import json
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

import fixturecopy
from cdexp import cli, disk as diskmod
from cdexp.archive import start
from cdexp.gui.state import DiskState
from test_zip_end import _command, _index_kind, _ls, _raw, _rows, env  # noqa: F401 (env is a fixture)

FIXTURES = Path(__file__).parent / "fixtures"
K = 1024
CANNOT_TELL = "cdexp cannot tell which"
ISO = gzip.decompress((FIXTURES / "optical-xorriso.iso.gz").read_bytes())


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


def test_a_locked_volume_is_not_passed_over_for_the_iso(env):
    data = bytearray(4 << 20)
    data[3:11] = b"-FVE-FS-"
    data[32 * K:len(ISO)] = ISO[32 * K:]
    (env / "raw.img").write_bytes(data)
    disk = cli.open_any(str(env / "raw.img"))
    vol = diskmod.get_volume(disk, "auto")
    assert (vol.label, vol.encryption, vol.unlocked) == ("0", "bitlocker", False)
    disk.close()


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
                         ("optical-mac.iso.gz", ["0", "0:rockridge", "0:joliet", "0:iso9660"]),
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


def test_what_is_asked_only_when_something_else_was_found(env, monkeypatch):
    """Over a remote disk each probe is a request."""
    def asked(*_args, **_kwargs):
        raise AssertionError("probed")

    monkeypatch.setattr(start, "volume_under", asked)
    assert _rows(_raw(env, "linux-ext4.img.gz"))[0][1] == "ext"


def test_starts_cut_short_or_filled_with_ones():
    for data in (b"", b"\0", b"\xff" * 70000, b"NXSB" * 20000, b"\xfc\x4e\x2b\xa9" * 20000, bytes(70000)):
        start.volume_under(io.BytesIO(data))
