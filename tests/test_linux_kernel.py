"""The Linux file system readers against Linux: each tests/fixtures/kernel-NAME.img.xz was made and then read by a real
kernel (6.8, in a VM: tests/linuxvm/recipes.py says step by step), and kernel-NAME.json.xz is what it saw: every
name, time, link target, size and SHA-256. The same comparison as tests/linuxvm runs on random file systems."""

import hashlib
import json
import lzma
import struct
import sys
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def differences(tmp_path, monkeypatch):
    """compared(NAME) -> [(class, path, detail)] of everything cdexp says otherwise than Linux."""
    from cdexp import cli

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    monkeypatch.syspath_prepend(str(FIXTURES.parent / "linuxvm"))
    import compare

    def compared(name):
        seen = json.loads(lzma.decompress((FIXTURES / f"kernel-{name}.json.xz").read_bytes()))
        data = lzma.decompress((FIXTURES / f"kernel-{name}.img.xz").read_bytes())
        assert hashlib.sha256(data).hexdigest() == seen["sha256"]
        image = tmp_path / f"{name}.img"
        image.write_bytes(data)
        return compare.compare(seen, str(image))["differences"]
    yield compared
    for module in ("compare", "filesystems"):
        sys.modules.pop(module, None)


def ext_folder(block, **options):
    from cdexp.extfix import dir_entries

    damage = []
    return list(dir_entries(block, options.pop("inodes", 100), options.pop("named", True), damage)), damage


def entry(inode, length, name, kind=1):
    return struct.pack("<IHBB", inode, length, len(name), kind) + name.ljust(length - 8, b"\0")


def of(found, *words):
    return [d for d in found if any(d[0].endswith(w) for w in words)]


def test_ext_times_before_1970_and_past_2038(differences):
    """Seconds were read as unsigned: 2^32 s too late before 1970 and in the later epochs."""
    assert of(differences("ext4"), "mtime", "atime", "ctime", "btime") == []


@pytest.mark.parametrize("name", ["xfs-v4", "xfs-v5"])
def test_xfs_times_before_1970_and_no_birth_time_in_version_4(differences, name):
    """Seconds were read as unsigned, and a version 4 inode's data fork as a birth time."""
    assert of(differences(name), "mtime", "atime", "ctime", "btime", "btime only in cdexp") == []


@pytest.mark.parametrize("name", ["ext4", "xfs-v4", "xfs-v5"])
def test_link_target_not_utf_8_is_written_as_names_are(differences, name):
    """A name's byte E9 is shown as \\xe9; a link's target had \\uDCE9, so it did not match the name it leads to."""
    assert of(differences(name), "link target") == []


def test_ext4_inline_file_is_read_whole(differences):
    """Only the 60 bytes in i_block were read: a file of 61 to about 150 bytes came out short."""
    assert of(differences("ext4"), "contents not read", "contents") == []


@pytest.mark.parametrize("name", ["ext4", "ext4-last-inode"])
def test_ext_folders_are_listed_whole(differences, name):
    """Left out: the entry in a folder's last 12 bytes, the volume's last inode, and what an inline folder holds."""
    assert of(differences(name), "listed", "not in Linux") == []


def test_a_damaged_ext_folder_entry_costs_its_block_and_is_said():
    good = entry(12, 12, b"a") + entry(100, 12, b"last")
    assert ext_folder(good) == ([(12, b"a", 1), (100, b"last", 1)], [])
    assert ext_folder(good, inodes=99)[0] == [(12, b"a", 1)] and ext_folder(good, inodes=99)[1]
    for bad in (struct.pack("<IHBB", 5, 0, 1, 1) + b"x\0\0\0", struct.pack("<IHBB", 5, 13, 1, 1) + b"x" * 12,
                struct.pack("<IHBB", 5, 400, 1, 1) + b"x\0\0\0", struct.pack("<IHBB", 5, 12, 200, 1) + b"x\0\0\0", b"\0" * 5):
        found, damage = ext_folder(good + bad)
        assert len(found) == 2 and len(damage) == 1, bad
    # no filetype feature: the byte after the name's length is its high byte
    assert ext_folder(struct.pack("<IHH", 12, 268, 256) + b"n" * 260, named=False)[0] == [(12, b"n" * 256, 0)]
    assert ext_folder(entry(0, 1024, b"")) == ([], [])


def test_an_ext_folder_with_a_wiped_block_is_said_to_be_read_in_part(tmp_path, monkeypatch):
    """At an entry of length 0 the rest of the folder was dropped with no word."""
    from cdexp import cli

    data = bytearray(lzma.decompress((FIXTURES / "kernel-ext4.img.xz").read_bytes()))
    at = -1
    while (at := data.find(b"abcdefgh", at + 1)) > 0:       # /full's first name, there and in the journal
        data[at - 8:at] = struct.pack("<IHBB", 13, 0, 8, 1)
    image = tmp_path / "wiped.img"
    image.write_bytes(data)
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    monkeypatch.syspath_prepend(str(FIXTURES.parent / "linuxvm"))
    import compare

    session, logged = compare.open_session(str(image))
    try:
        assert any("/full" in line and "in part" in line and "length 0" in line for line in logged), logged
        assert "/full" in json.loads(session.index.meta()["unreadable_paths"])
    finally:
        session.close()
        sys.modules.pop("compare", None)
