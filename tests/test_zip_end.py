"""A ZIP archive known only from its end, in an image without a partition table. A ZIP's directory is at its end, so a
self-extracting ZIP behind a program is one, and so was a whole file system with a ZIP or an Office document in its
last 64 KiB: `info` listed that ZIP as the only volume and said nothing of the file system (reported 2026-12-23 on
UFS2). What the image starts with decides (cdexp/archive/tail.py); the ZIP is named on that volume and opens as "0:zip".

The file systems are the committed fixtures, each with a small ZIP written 8 KiB before the end of the image, where a
file near the end of a full stick lies; the APFS container, the raw CD and the swap area are made from them here."""

import io
import json
import re
import struct
import tarfile
import zipfile
from pathlib import Path

import pytest

import fixturecopy
from cdexp import cli, disk as diskmod, index
from cdexp.archive import start, tail
from cdexp.gui.state import DiskState

FIXTURES = Path(__file__).parent / "fixtures"
SAID = "a ZIP archive ends near the end of the image, at byte "


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


def _zip(comment: bytes = b"") -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr(zipfile.ZipInfo("inside.txt"), b"in the zip")    # a fixed time: the same bytes at each call
        z.comment = comment
    return out.getvalue()


def _with_zip(source: Path, before_end: int = 8192) -> tuple[Path, int]:
    """(a copy of `source` with a ZIP `before_end` bytes before its end, where the ZIP starts)."""
    out = source.with_name("with-zip.img")
    fixturecopy.copy(source, out)
    at = source.stat().st_size - before_end
    with open(out, "r+b") as fh:
        fh.truncate(source.stat().st_size)
        fh.seek(at)
        fh.write(_zip())
    return out, at


def _raw(folder: Path, name: str) -> Path:
    out = folder / "raw.img"
    fixturecopy.unpack(FIXTURES / name, out)
    if name.startswith("squashfs"):         # smaller than the 8 KiB: a partition larger than its file system
        with open(out, "r+b") as fh:
            fh.truncate(1 << 20)
    return out


def _apfs(folder: Path) -> Path:
    """The disk image's APFS partition on its own: a plain volume and one FileVault encrypts."""
    with tarfile.open(FIXTURES / "apfs-encrypted.tar.xz") as tar:
        tar.extractall(folder, filter="data")
    disk = cli.open_any(str(folder / "apfs-encrypted.sparseimage"))
    part = next(v for v in diskmod.volumes(disk, detect=False) if "APFS container" in v.description)
    plain = folder / "raw.img"
    with open(plain, "wb") as out:
        part.fh.seek(0)
        fixturecopy.copyfileobj(part.fh, out)
        out.truncate(part.size)
    disk.close()
    return plain


def _rows(path: Path) -> list[tuple]:
    disk = cli.open_any(str(path))
    try:
        return [(v.label, v.fs_type, v.offset, v.size, v.tree, diskmod.detect_encryption(v.fh) if not v.fs_type else None,
                 getattr(v.fh, "cdexp_unreadable", None), v.description) for v in diskmod.volumes(disk)]
    finally:
        disk.close()


def _same_but_for_the_zip(plain: Path, zipped: Path, at: int) -> list[tuple]:
    """The volumes are those of the image without the ZIP, but for the ZIP named on the first and listed last."""
    before, after = _rows(plain), _rows(zipped)
    inside = [r for r in after if r[0] == "0:md:0:zip"]         # a RAID1 lists what is in its array too
    assert len(inside) == sum(r[0] == "0:md" for r in after)     # or the line below would hold for none at all
    assert all(r[3:5] == after[-1][3:5] and r[-1].endswith("(inside the array 0:md)") for r in inside)
    after = [r for r in after if r not in inside]
    end = at + len(_zip())
    note = f" ({SAID}{end}: volume 0:zip)"
    assert note in after[0][-1]
    assert after[-1][:5] == ("0:zip", "archive", at, end - at, "archive:zip")
    assert [r[:-1] + (r[-1].replace(note, ""),) for r in after[:-1]] == before
    return after


@pytest.mark.parametrize("name,fs_type", [
    ("linux-ext4.img.gz", "ext"), ("floppy-1440.img.gz", "fat"), ("exfat-macos.img.gz", "exfat"),
    ("ntfs-slack.img.gz", "ntfs"), ("xfs-log-clean.img.xz", "xfs"), ("ufs2.img.gz", "ufs"), ("ufs1.img.gz", "ufs"),
    ("reiserfs-3.6.img.gz", "reiserfs"), ("btrfs-plain.img.gz", "btrfs"), ("squashfs-gzip.img.gz", "squashfs"),
    ("f2fs-default.img.gz", "f2fs"), ("qnx4.bin.gz", "qnx"), ("retro/atari.st.gz", "fat"),
    ("luks2.img.gz", None), ("md/fs-raid5-0.img.gz", None), ("md/fs-raid1-0.img.gz", None),
    ("md/ddf-raid5-0.img.gz", None), ("zfs/tank12-e1.img.xz", None), ("lvm.bin.gz", None)])
def test_a_zip_near_the_end_does_not_hide_the_file_system(env, name, fs_type):
    plain = _raw(env, name)
    zipped, at = _with_zip(plain)
    rows = _same_but_for_the_zip(plain, zipped, at)
    assert rows[0][1] == fs_type
    if name == "luks2.img.gz":
        assert rows[0][5] == "luks"


def test_an_apfs_container_with_a_filevault_volume(env):
    plain = _apfs(env)
    zipped, at = _with_zip(plain)
    rows = _same_but_for_the_zip(plain, zipped, at)
    assert [r for r in rows if (r[4] or "").startswith("apfs:") and "encrypted (FileVault)" in r[-1]]


def test_bitlocker_swap_and_a_file_system_only_named(env):
    """Made up: the signature alone, which is all `info` goes by for these."""
    for at, magic in ((3, b"-FVE-FS-"), (4086, b"SWAPSPACE2"), (0, b"UBI#")):
        plain = env / "raw.img"
        data = bytearray(1 << 20)
        data[at:at + len(magic)] = magic
        plain.write_bytes(data)
        zipped, start = _with_zip(plain)
        assert _same_but_for_the_zip(plain, zipped, start)[0][4] is None


def test_a_raw_cd_image(env):
    fixturecopy.unpack(FIXTURES / "optical-xorriso.iso.gz", env / "cd.iso")
    iso = (env / "cd.iso").read_bytes()
    sectors = bytearray()
    for n in range(0, len(iso), 2048):
        m, rest = divmod(n // 2048 + 150, 75 * 60)
        head = bytes(int(str(x), 16) for x in (m, rest // 75, rest % 75))
        sectors += b"\0" + b"\xff" * 10 + b"\0" + head + b"\1" + iso[n:n + 2048] + bytes(288)
    plain = env / "raw.img"
    plain.write_bytes(sectors + bytes(2352 * 8))
    zipped, at = _with_zip(plain)
    rows = _same_but_for_the_zip(plain, zipped, at)
    assert "tree of the raw CD image" in rows[0][-1] and rows[0][1] == "iso9660"


def test_info_and_the_api_say_it(env, capsys):
    zipped, at = _with_zip(_raw(env, "linux-ext4.img.gz"))
    cli.main(["info", str(zipped)])
    out = capsys.readouterr().out
    assert re.search(r"^  \[0\] .* ext +whole disk \(" + SAID, out, re.M) and "vhd:      no footer (raw image)" in out
    assert "\nimage:" not in out and re.search(r"^  \[0:zip\] .* archive zip archive near the end", out, re.M)
    disk = cli.open_any(str(zipped))
    layout = DiskState("t", str(zipped), disk).layout()
    disk.close()
    assert layout["image"] is None
    assert [(v["label"], v["fs_type"]) for v in layout["volumes"]] == [("0", "ext"), ("0:zip", "archive")]
    assert SAID in layout["volumes"][0]["description"]


def _command(capsysbinary, *args) -> bytes:
    capsysbinary.readouterr()
    cli.main(list(args))
    return capsysbinary.readouterr().out


def test_both_open(env, capsysbinary):
    """Each by its label, and without -v the file system."""
    zipped = str(_with_zip(_raw(env, "linux-ext4.img.gz"))[0])
    assert _command(capsysbinary, "cat", zipped, "-v", "0:zip", "/inside.txt") == b"in the zip"
    assert b"lost+found" in _command(capsysbinary, "ls", zipped, "-v", "0", "/")
    chosen = _command(capsysbinary, "ls", zipped, "/")
    assert b"lost+found" in chosen and b"inside.txt" not in chosen


def test_an_encrypted_zip_opens_with_its_password(env, capsysbinary):
    zipped = str(_with_zip(_raw(env, "linux-ext4.img.gz"))[0])
    alone = FIXTURES / "archives" / "securezip" / "lorem-secure-aes128.zip"
    with open(zipped, "r+b") as fh:
        fh.seek(-8192, io.SEEK_END)
        fh.write(alone.read_bytes())
    (env / "password").write_text("lorem.txt", encoding="utf-8")
    read = []
    for source, label in ((zipped, "0:zip"), (str(alone), "0")):
        _command(capsysbinary, "unlock", source, "-v", label, "--password-file", str(env / "password"))
        read.append(_command(capsysbinary, "cat", source, "-v", label, "/lorem.txt"))
    assert read[0] == read[1] and read[0]


def test_a_locked_volume_is_not_passed_over_for_the_zip(env):
    """Without -v, the disk is its volume, locked or not: the ZIP is not opened in its place."""
    zipped = _with_zip(_raw(env, "luks2.img.gz"))[0]
    disk = cli.open_any(str(zipped))
    vol = diskmod.get_volume(disk, "auto")
    assert (vol.label, vol.encryption, vol.unlocked) == ("0", "luks", False)
    disk.close()


@pytest.mark.parametrize("name,at,data,said", [
    ("ntfs-slack.img.gz", 0x30, bytes(16), "NTFS"),             # $MFT and $MFTMirr's places, in the copy too
    ("floppy-1440.img.gz", 0, b"\0", "FAT12"),                  # its jump instruction
    ("linux-ext4.img.gz", 1024 + 32, bytes(4), "ext2, ext3 or ext4"),   # blocks per group: no descriptors
    ("xfs-log-clean.img.xz", 4, bytes(4), "XFS")])              # its block size
def test_a_damaged_file_system_is_said(env, name, at, data, said):
    """Its reader refuses it without a word: the ZIP is not then the disk's one volume."""
    plain = _raw(env, name)
    with open(plain, "r+b") as fh:
        fh.seek(at)
        fh.write(data)
        if said == "NTFS":                      # else it opens by the copy of its boot sector, in its last sector
            fh.seek(-512, 2)
            assert fh.read(8)[3:] == b"NTFS "
            fh.seek(-512 + at, 2)
            fh.write(data)
        for group in (1, 2) if said == "XFS" else ():   # else it opens by the copy of its superblock in one of these
            fh.seek(group * 20480 * 4096)
            assert fh.read(4) == b"XFSB"
            fh.write(data)
    assert _rows(plain)[0][1] is None, "the damage must stop the reader, or this tests nothing"
    rows = _rows(_with_zip(plain)[0])
    assert [(r[0], r[1]) for r in rows] == [("0", None), ("0:zip", "archive")]
    assert re.search(rf"whole disk.* \({said}, recognised by its .* but not read\) \({SAID}", rows[0][-1])


def test_a_partitioned_disk_is_not_called_a_zip(env, capsys, fat_image):
    """Its volumes were right; the image line said "zip archive"."""
    plain = env / "raw.img"
    fixturecopy.copy(fat_image, plain)
    zipped, _at = _with_zip(plain)
    cli.main(["info", str(zipped)])
    out = capsys.readouterr().out
    assert f"image:    disk image; {SAID}" in out and " fat " in out and "0:zip" not in out
    start, length = re.search(r"`cdexp read DISK (\d+) (\d+)` copies it out", out).groups()
    capsys.readouterr()
    disk = cli.open_any(str(zipped))
    disk.seek(int(start))
    assert disk.read(int(length)) == _zip()
    disk.close()


PROGRAM = b"MZ" + bytes(range(256)) * 40


@pytest.mark.parametrize("data", [
    PROGRAM + _zip(), b"\x7fELF" + PROGRAM + _zip(), b"no file system in these bytes " * 400 + _zip(),
    bytes(70000) + _zip(), _zip(b"a comment"), PROGRAM + _zip(b"a comment")],
    ids=["windows-program", "elf-program", "other-bytes", "zeros", "comment", "program-and-comment"])
def test_a_zip_with_no_file_system_before_it_is_one_still(env, data):
    path = env / "x.zip"
    path.write_bytes(data)
    (row,) = _rows(path)
    assert row[:3] == ("0", "archive", 0) and row[4] == "archive:zip" and row[-1] == "zip archive"
    disk = cli.open_any(str(path))
    assert cli.image_format(disk) == "zip archive"
    disk.close()


def test_a_zip_from_the_first_byte_is_one_whatever_a_member_looks_like(env):
    """A stored member that puts ext4's superblock where a file system's would be: the ZIP starts the image, and what
    follows is not asked."""
    fixturecopy.unpack(FIXTURES / "linux-ext4.img.gz", env / "ext.img")
    ext = (env / "ext.img").read_bytes()
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("a", ext[31:])       # its data starts at byte 31: every byte of the volume in its own place
    path = env / "x.zip"
    path.write_bytes(out.getvalue())
    assert diskmod.detect_filesystem(io.BytesIO(out.getvalue()))[0] == "ext"
    assert [r[4] for r in _rows(path)] == ["archive:zip"]


def _member(name: str, data: bytes) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr(name, data)
    return out.getvalue()


def _two(env, name: str, first: bytes) -> tuple[Path, int]:
    zipped, at = _with_zip(_raw(env, name))
    with open(zipped, "r+b") as fh:
        fh.write(first)
    return zipped, at


def _names(path: Path, label: str) -> list[str]:
    disk = cli.open_any(str(path))
    try:
        return [m.stored for m in diskmod.get_volume(disk, label).fs.members()]
    finally:
        disk.close()


FIRST = {"whole": lambda: _member("first.txt", b"one"), "cut": lambda: _member("first.txt", bytes(range(256)) * 8)[:512]}


@pytest.mark.parametrize("first", FIRST)
@pytest.mark.parametrize("name,fs_type", [("linux-ext4.img.gz", "ext"), ("btrfs-plain.img.gz", "btrfs"),
                                          ("ntfs-slack.img.gz", "ntfs"), ("f2fs-default.img.gz", "f2fs")])
def test_a_zip_over_the_start_and_one_near_the_end_hide_nothing(env, name, fs_type, first):
    """The last ZIP was taken for a member of the first, and the two for an archive that is all of the disk."""
    path, at = _two(env, name, FIRST[first]())
    rows = _rows(path)
    assert [r[:3] for r in rows] == [("0", fs_type, 0), ("0:zip", "archive", 0), ("0:zip-end", "archive", at)]
    assert "volume 0:zip:" in rows[0][-1] and f"{SAID}{at + len(_zip())}: volume 0:zip-end)" in rows[0][-1]
    assert (_names(path, "0:zip"), _names(path, "0:zip-end")) == (["first.txt"], ["inside.txt"])
    disk = cli.open_any(str(path))
    assert "zip" not in (cli.image_format(disk) or "") and diskmod.get_volume(disk, "auto").label == "0"
    disk.close()


def test_two_zips_and_a_damaged_file_system(env):
    """Its reader refuses it, so only its signature says that it is there."""
    path, _at = _two(env, "linux-ext4.img.gz", FIRST["cut"]())
    with open(path, "r+b") as fh:
        fh.seek(1024 + 32)
        fh.write(bytes(4))              # blocks per group
    rows = _rows(path)
    assert [(r[0], r[1]) for r in rows] == [("0", None), ("0:zip", "archive")]
    assert "ext2, ext3 or ext4, recognised by its superblock" in rows[0][-1] and SAID in rows[0][-1]
    assert _names(path, "0:zip") == ["inside.txt"]


def test_two_zips_and_no_file_system(env):
    """The first is volume 0 as before, and says that there is another; a member of a ZIP cut short is no other."""
    first, last = _member("first.txt", b"one"), _zip()
    path = env / "x.img"
    path.write_bytes(first + bytes(300000) + last + bytes(4096))
    (row,) = _rows(path)
    assert row[4] == "archive:zip" and _names(path, "0") == ["first.txt"]
    at, length = re.search(r"another one: a ZIP archive ends .*`cdexp read DISK (\d+) (\d+)` copies it out", row[-1]).groups()
    assert (int(at), int(length)) == (len(first) + 300000, len(last))
    outer = _member("nested.zip", _member("a", bytes(200000)))
    path.write_bytes(outer[:outer.rfind(b"PK\x01\x02")])
    (row,) = _rows(path)
    assert row[4] == "archive:zip" and "another one" not in row[-1] and _names(path, "0") == ["nested.zip"]


def test_second_zips_records_that_do_not_add_up():
    first, last = _member("first.txt", b"one"), _zip()
    data = first + bytes(4096) + last
    at = len(data) - 22
    assert tail.second_zip(io.BytesIO(data)) == tail.TailZip(len(first) + 4096, len(data), True, len(first) + 4096)
    assert tail.second_zip(io.BytesIO(first)) is None and tail.second_zip(io.BytesIO(bytes(4096) + last)) is None
    assert start.whole_zip(io.BytesIO(first)) and not start.whole_zip(io.BytesIO(data))
    for field in (10, 12, 16):                  # members, the directory's size and its place
        for value in (0, 1, 0xFFFF, 0xFFFFFFF0, 0xFFFFFFFF):
            bad = bytearray(data)
            struct.pack_into("<I" if field > 10 else "<H", bad, at + field, value & (0xFFFFFFFF if field > 10 else 0xFFFF))
            found = tail.second_zip(io.BytesIO(bytes(bad)))
            assert found is None or 0 < found.start < found.end == len(data) and 0 < found.before <= len(data)


def test_split_zips_and_aff4_logical_images_are_as_they_were(env):
    split = FIXTURES / "archives" / "split"
    assert [r[4] for r in _rows(split / "set.zip")] == ["archive:zip"]
    with tarfile.open(FIXTURES / "aff4-logical.tar.gz") as tar:
        tar.extractall(env, filter="data")
    assert [r[4] for r in _rows(env / "plain.aff4")] == ["archive:aff4l"]


def test_an_image_without_a_zip_is_not_probed_more(env, monkeypatch):
    """Over a remote disk each probe is a request: only a ZIP found from its end alone asks for them."""
    def asked(*_args):
        raise AssertionError("probed")

    monkeypatch.setattr(tail, "volume_at_start", asked)
    monkeypatch.setattr(tail, "_raw_cd", asked)
    assert _rows(_raw(env, "linux-ext4.img.gz"))[0][1] == "ext"
    assert _rows(FIXTURES / "archives" / "basic.zip")[0][1] == "archive"


def test_damaged_end_records():
    """The end record's numbers are the image's to write: the ZIP starts where one does, or is said not to."""
    good = _zip()
    at = good.rfind(b"PK\x05\x06")
    for value in (0xFFFFFFF0, 1, 0xFFFFFFFF, 0):
        bad = bytearray(bytes(4096) + good)
        struct.pack_into("<I", bad, 4096 + at + 16, value)
        found = tail.tail_zip(io.BytesIO(bytes(bad)))
        assert found is None or (not found.whole and 0 <= found.start < found.end == len(bad))
        assert found is None or "cdexp read" not in found.copy_out
    assert tail.tail_zip(io.BytesIO(bytes(4096) + good)) == tail.TailZip(4096, 4096 + len(good), True)
    for cut in range(1, 22):
        assert tail.tail_zip(io.BytesIO(bytes(4096) + good[:-cut])) is None
    assert tail.tail_zip(io.BytesIO(b"")) is None and tail.tail_zip(io.BytesIO(good)) is None


def test_a_zip_in_pieces_is_listed_still(env):
    """A fragmented file: its last piece holds the directory, its first is elsewhere. What it holds is listed."""
    plain = _raw(env, "linux-ext4.img.gz")
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("big.bin", bytes(range(256)) * 64)
    zipped = env / "with-zip.img"
    data = bytearray(plain.read_bytes())
    data[-8192:-8192 + 4096] = out.getvalue()[-4096:]
    zipped.write_bytes(data)
    rows = _rows(zipped)
    assert [(r[0], r[1]) for r in rows] == [("0", "ext"), ("0:zip", "archive")]
    disk = cli.open_any(str(zipped))
    assert [m.stored for m in diskmod.get_volume(disk, "0:zip").fs.members()] == ["big.bin"]
    disk.close()


@pytest.mark.parametrize("name,kind", [("ffs.adf.gz", "adf"), ("plain.hdf.gz", "adf"), ("test.d64.gz", "d64"),
                                       ("test.d81.gz", "d64")])
def test_an_amiga_or_commodore_disk_with_a_zip_near_its_end(env, name, kind):
    """No signature at their start that recognize can go by first: a ZIP was looked for before them."""
    plain = _raw(env, f"retro/{name}")
    zipped, at = _with_zip(plain)
    assert _same_but_for_the_zip(plain, zipped, at)[0][4] == f"archive:{kind}"


# -- a DMG or a VHD as the last file -----------------------------------------------------------------------------------

def _footer(kind: int, size: int) -> bytes:
    """A VHD footer (Microsoft's Virtual Hard Disk Image Format Specification: cookie, data offset, sizes, type)."""
    out = bytearray(512)
    out[:8] = b"conectix"
    struct.pack_into(">Q", out, 16, (1 << 64) - 1 if kind == 2 else 512)
    struct.pack_into(">QQ", out, 40, size, size)
    struct.pack_into(">I", out, 60, kind)
    struct.pack_into(">I", out, 64, ~sum(out) & 0xFFFFFFFF)
    return bytes(out)


def _last_file(kind: str, folder: Path) -> bytes:
    if kind == "dmg":
        return (FIXTURES / "dmg-hfs-zlib.dmg").read_bytes()
    if kind == "dynamic":
        fixturecopy.unpack(FIXTURES / "vhd-dynamic.vhd.xz", folder / "d.vhd")
        whole = (folder / "d.vhd").read_bytes()
        return whole[:4096] + whole[-512:]      # its header and its footer: what tells it from the disk's own
    return bytes(65536) + _footer(2, 65536)


@pytest.mark.parametrize("name,fs_type", [("linux-ext4.img.gz", "ext"), ("fat32-test.img.gz", "fat"),
                                          ("luks2.img.gz", None)])
@pytest.mark.parametrize("kind,said", [("dmg", "an Apple disk image (DMG) ends"), ("dynamic", "a dynamic VHD ends"),
                                       ("fixed", "a fixed VHD of 65536 bytes ends")])
def test_a_disk_image_as_the_last_file_is_not_the_disk(env, capsys, name, fs_type, kind, said):
    """Whole or partitioned, the disk was refused ("DMG: unreadable property list", "VHD: no dynamic disk header") or,
    for a fixed VHD, read as only as long as that VHD."""
    plain = _raw(env, name)
    before = _rows(plain)
    last = _last_file(kind, env)
    with open(plain, "r+b") as fh:
        fh.seek(-len(last), io.SEEK_END)
        fh.write(last)
    assert _rows(plain) == before and before[0][1] == fs_type
    cli.main(["info", str(plain)])
    out = capsys.readouterr().out
    assert f"image:    disk image; {said} at the end of the image" in out
    if kind == "fixed":
        start, length = map(int, re.search(r"`cdexp read DISK (\d+) (\d+)`", out).groups())
        assert plain.read_bytes()[start:start + length] == last


def test_disk_images_themselves_are_as_they_were(env):
    fixturecopy.unpack(FIXTURES / "linux-ext4.img.gz", env / "ext.img")
    ext = (env / "ext.img").read_bytes()
    (env / "fixed.vhd").write_bytes(ext + _footer(2, len(ext)))
    fixturecopy.unpack(FIXTURES / "vhd-dynamic.vhd.xz", env / "d.vhd")
    for path, said in ((env / "fixed.vhd", None), (env / "d.vhd", "VHD"), (FIXTURES / "dmg-hfs-zlib.dmg", "UDIF")):
        disk = cli.open_any(str(path))
        found = cli.image_format(disk)
        assert (found is None) if said is None else (said in found and "ends at the end" not in found), path
        disk.close()
    assert _rows(env / "fixed.vhd")[0][:4] == ("0", "ext", 0, len(ext))


def test_a_damaged_dmg_or_vhd_is_said_to_be_one_still(env):
    """Nothing known starts the file, so the trailer is all there is to go by."""
    fixturecopy.unpack(FIXTURES / "vhd-dynamic.vhd.xz", env / "d.vhd")
    dmg, vhd = bytearray((FIXTURES / "dmg-hfs-zlib.dmg").read_bytes()), bytearray((env / "d.vhd").read_bytes())
    at, = struct.unpack_from(">Q", dmg, len(dmg) - 512 + 0xD8)
    dmg[at:at + 512] = bytes(512)
    vhd[:2048] = bytes(2048)
    for data, said in ((dmg, "DMG: "), (vhd, "VHD: no dynamic disk header")):
        (env / "x.img").write_bytes(data)
        with pytest.raises(SystemExit, match=said):
            cli.open_any(str(env / "x.img"))


def test_trailers_whose_numbers_are_not_to_be_believed():
    for trailer in (b"koly" + b"\xff" * 508, b"koly" + bytes(508), b"conectix" + b"\xff" * 504,
                    b"conectix" + bytes(504), _footer(2, (1 << 64) - 1), _footer(3, 0), _footer(4, 0)):
        assert tail.foreign_trailer(io.BytesIO(bytes(4096) + trailer)) is None
    nested = _footer(2, 512) * 4000         # each sector a footer: asked about once, not once inside another
    assert tail.foreign_trailer(io.BytesIO(nested)) is None
    assert tail.foreign_trailer(io.BytesIO(b"")) is None


# -- what an earlier build kept --------------------------------------------------------------------------------------

def _as_an_earlier_build(monkeypatch, run):
    """`run()` with the volumes as builds before 2026-12-23 gave them: the ZIP, whatever comes before it."""
    with monkeypatch.context() as m:
        m.setattr(tail, "tail_zip", lambda _fh: None)
        m.setattr(start, "archive_beside", lambda _fh, _kind: None)
        return run()


def _kept(env) -> Path:
    return next((env / "cache").rglob("*.sqlite"))


def _index_kind(env) -> str:
    db = index.open_index(_kept(env))
    try:
        return db.meta()["fs_type"]
    finally:
        db.db.close()


def _ls(capsys, *args) -> str:
    capsys.readouterr()
    cli.main(["ls", *args, "/"])
    return capsys.readouterr().out


def test_an_index_of_the_zip_is_not_the_file_systems(env, capsys, monkeypatch):
    """Same label, same place: only the type the index recorded tells the two apart."""
    zipped = str(_with_zip(_raw(env, "linux-ext4.img.gz"))[0])
    assert "inside.txt" in _as_an_earlier_build(monkeypatch, lambda: _ls(capsys, zipped))
    assert _index_kind(env) == "archive"
    now = _ls(capsys, zipped)
    assert "inside.txt" not in now and "lost+found" in now
    assert _index_kind(env) == "ext"
    monkeypatch.setattr(cli, "build_index", None)       # and that one is kept
    assert _ls(capsys, zipped) == now


@pytest.mark.parametrize("fs_type", ["ext", None])      # None: an APFS container, whose volumes are beside it
def test_the_gui_does_not_show_the_zips_index(env, capsys, monkeypatch, fs_type):
    zipped = str(_with_zip(_raw(env, "linux-ext4.img.gz") if fs_type else _apfs(env))[0])

    def layout():
        disk = cli.open_any(zipped)
        try:
            state = DiskState("t", zipped, disk)
            whole = state.layout()["volumes"][0]
            return whole["indexed"], state.layout(nowait=True)["volumes"][0]["indexed"], whole["fs_type"]
        finally:
            disk.close()

    _as_an_earlier_build(monkeypatch, lambda: _ls(capsys, zipped))
    assert _as_an_earlier_build(monkeypatch, layout) == (True, True, "archive")
    assert layout() == (False, False, fs_type)


def test_volumes_json_of_an_earlier_build(env, capsys, monkeypatch, range_server):
    """A remote disk's types are kept in volumes.json: "auto" (no -v) went by them, and took an APFS container's
    partition, marked "archive", for a volume with files."""
    url = range_server(_with_zip(_apfs(env))[0])
    assert "inside.txt" in _as_an_earlier_build(monkeypatch, lambda: _ls(capsys, url))
    kept = next((env / "cache").rglob("volumes.json"))
    assert json.loads(kept.read_text(encoding="utf-8")) == {"0": "archive"}
    assert "inside.txt" not in _ls(capsys, url)
    assert json.loads(kept.read_text(encoding="utf-8"))["0"] is None


def test_the_owner_table_of_the_zip_is_not_the_file_systems(env, tmp_path):
    """The table's key counts the index's entries: a ZIP and a file system with as many shared one."""
    from cdexp import owner

    def made(kind: str):
        found = index.Index(tmp_path / "volume-0.sqlite")
        found._reset()
        found._finish({"fs_type": kind, "volume": "0"})
        return index.open_index(tmp_path / "volume-0.sqlite")

    old = made("archive")
    volume = diskmod.Volume("0", 0, 0, "", io.BytesIO(), "archive")
    owner.build(volume, old)
    assert owner.ready(old)
    old.db.close()
    new = made("ext")
    assert owner.ready(new) is None
    new.db.close()


def _wiped_gpt_with_a_zip(folder: Path) -> tuple[bytearray, int]:
    """A disk whose first sectors are zeros, with its backup GPT whole and a ZIP near its end, before that GPT."""
    import test_gptcheck

    image = test_gptcheck._gpt()
    image[:34 * 512] = bytes(34 * 512)
    at = len(image) - 33 * 512 - 4096
    image[at:at + len(_zip())] = _zip()
    return image, at


def test_a_wiped_disks_backup_gpt_is_not_hidden_by_a_zip(env):
    """The ZIP is a file of a partition the backup GPT still places: the partitions are listed, not the ZIP alone."""
    image, _ = _wiped_gpt_with_a_zip(env)
    path = env / "wiped.img"
    path.write_bytes(image)
    rows = _rows(path)
    assert len(rows) == 3 and "0:zip" not in [r[0] for r in rows], rows
    assert "sector 0 holds no partition table: " in rows[0][-1] and "backup GPT" in rows[0][-1]


def test_a_damaged_file_system_an_old_gpt_and_a_zip_are_all_said(env):
    """A damaged XFS on the whole disk, with a backup GPT from before and a ZIP: none of the three ends the listing or
    takes the place of the volume."""
    image, _ = _wiped_gpt_with_a_zip(env)
    xfs = _raw(env, "xfs-log-clean.img.xz").read_bytes()[:4096]
    image[:4096] = xfs[:4] + bytes(4) + xfs[8:]
    path = env / "xfs-was-gpt.img"
    path.write_bytes(image)
    rows = _rows(path)
    assert [(r[0], r[1]) for r in rows] == [("0", None), ("0:zip", "archive")]
    assert "a GPT lists 3 partitions, and this is XFS, recognised by its superblock but not read" in rows[0][-1]
    assert SAID in rows[0][-1]
