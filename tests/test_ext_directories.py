"""ext directories against e2fsprogs (tests/fixtures/make-ext4-directories.sh): files kept in the inode (inline_data), a
folder whose last entry fills its block, and a file in the volume's last inode. dissect.extfs left all of these out of a
listing, with nothing said (cdexp/extfix.py, iterdir)."""

import gzip
import hashlib
import io
import json
import struct
from pathlib import Path

import pytest

from cdexp import cli, extfix, files, index
from cdexp.blob import LocalDisk
from cdexp.disk import volumes
import fixturecopy

FIXTURES = Path(__file__).parent / "fixtures"
TRUTH = json.loads((FIXTURES / "ext-directories.json").read_text(encoding="utf-8"))


def _indexed(tmp_path, data: bytes):
    """({path: row, with the SHA-256 of what is read}, the build's facts) of an image's one volume."""
    path = tmp_path / "ext.img"
    path.write_bytes(data)
    disk = LocalDisk(str(path))
    volume = volumes(disk)[0]
    built = index.build_index(volume, disk, tmp_path / "i.db", log=lambda *_: None)
    rows = {r["path"]: dict(r) for r in built.db.execute("SELECT * FROM entries")}
    for row in rows.values():
        if row["kind"] == "file":
            row["sha256"] = hashlib.sha256(b"".join(files.stream(volume, disk, row))).hexdigest()
    info = built.meta()
    built.db.close()
    disk.close()
    return rows, info


def _image(name: str) -> bytearray:
    return bytearray(gzip.decompress((FIXTURES / f"{name}.img.gz").read_bytes()))


def _fs(data):
    extfix.patch()
    from dissect.extfs import ExtFS

    return ExtFS(io.BytesIO(bytes(data)))


def _inode_at(fs, path: str) -> int:
    group, slot = divmod(fs.get(path).inum - 1, fs.sb.s_inodes_per_group)
    return fs._read_group_desc(group).bg_inode_table_lo * fs.block_size + slot * fs.sb.s_inode_size


@pytest.mark.parametrize("name", ["ext4-inline", "ext2-full-directory"])
def test_every_file_e2fsprogs_lists_is_listed_and_read(name, tmp_path):
    rows, info = _indexed(tmp_path, _image(name))
    want = TRUTH[name]
    assert set(rows) - {"/"} == set(want) and info["unreadable_dirs"] == "0"
    for path, fact in want.items():
        row = rows[path]
        assert row["ref"] == fact["inode"], path
        if "sha256" in fact:
            assert (row["size"], row["sha256"]) == (fact["size"], fact["sha256"]), path
        assert row["link"] == fact.get("link"), path


def test_the_fixtures_have_the_cases():
    full, inline = _fs(_image("ext2-full-directory")), _fs(_image("ext4-inline"))
    assert full.get("/d").size == full.block_size                               # one block, and its last entry fills it
    block = full.get("/d").open().read()
    assert struct.unpack_from("<H", block, len(block) - 8)[0] == 12 and block[-4:] == b"0082"
    assert max(f["inode"] for f in TRUTH["ext2-full-directory"].values()) == full.sb.s_inodes_count
    assert inline.sb.s_inode_size == 512
    for path in ("/small", "/bytes-61", "/bytes-150", "/long-link"):
        assert inline.get(path).inode.i_flags & 0x10000000, path


def test_a_folder_that_goes_on_in_the_inodes_attribute(tmp_path):
    """Linux keeps an inline folder's entries past 60 bytes in system.data, as a second run of entries (e2fsprogs gives
    such a folder a block, so this one is written over the 150-byte file)."""
    data = _image("ext4-inline")
    at = _inode_at(_fs(data), "/bytes-150")
    text = (b"0123456789abcdef" * 10)[60:150]
    target = TRUTH["ext4-inline"]["/bytes-59"]["inode"]
    second = data.index(text, at, at + 512)

    def entry(name, length):
        return struct.pack("<IHBB", target, length, len(name), 1) + name.ljust(length - 8, b"\0")

    struct.pack_into("<H", data, at, 0o040755)
    struct.pack_into("<I", data, at + 4, 148)
    data[at + 0x28:at + 0x64] = struct.pack("<I", 2) + entry(b"one", 12) + entry(b"two", 44)
    data[second:second + 88] = entry(b"three", 16) + entry(b"four", 72)
    rows, info = _indexed(tmp_path, data)
    assert {p for p in rows if p.startswith("/bytes-150/")} == {f"/bytes-150/{n}" for n in ("one", "two", "three", "four")}
    assert rows["/bytes-150/four"]["sha256"] == TRUTH["ext4-inline"]["/bytes-59"]["sha256"]
    assert info["unreadable_dirs"] == "0"


def test_a_damaged_block_costs_a_folder_that_block_only_and_is_said(tmp_path, monkeypatch):
    data = _image("ext4-inline")
    fs = _fs(data)
    start, count = fs.get("/large").dataruns()[0]
    assert count == 3
    struct.pack_into("<H", data, start * fs.block_size + 4, 0)                  # the first entry's length: 0
    rows, info = _indexed(tmp_path, data)
    kept = {p for p in rows if p.startswith("/large/")}
    in_first = {p for p in TRUTH["ext4-inline"] if p.startswith("/large/")} - kept
    assert kept and in_first and info["unreadable_dirs"] == "1"
    why = json.loads(info["unreadable_paths"])["/large"]
    assert "1 of its blocks are damaged (an entry at 0x0 is 0 bytes long)" in why and "are listed" in why

    monkeypatch.setattr(extfix, "MAX_DAMAGED_BLOCKS", 1)                        # and only so many are gone through
    (tmp_path / "again").mkdir()
    rows, info = _indexed(tmp_path / "again", data)
    assert not any(p.startswith("/large/") for p in rows)
    assert "its blocks after these were not read" in json.loads(info["unreadable_paths"])["/large"]


def test_an_entry_naming_an_inode_the_volume_does_not_have_is_said():
    entry = struct.pack("<IHBB", 200, 12, 1, 1) + b"x\0\0\0" + struct.pack("<IHBB", 128, 52, 1, 9) + b"y".ljust(44, b"\0")
    found = []
    with pytest.raises(ValueError, match="1 entries name inodes the volume does not have"):
        for one in extfix.directory_block(entry, 128, True):
            found.append(one)
    assert found == [(128, b"y", 9)]            # the last inode is one; an unknown file type costs nothing


def test_what_an_inode_holds_itself_has_no_blocks():
    """The text of a short link, and inline data, were read as a block map: the link then "owned" others' blocks."""
    fs = _fs(_image("ext4-inline"))
    for path in ("/short-link", "/long-link", "/small", "/bytes-150"):
        assert fs.get(path).dataruns() == [], path
    assert fs.get("/bytes-3000").dataruns()


def test_bigalloc_is_named_not_taken_for_an_empty_disk(tmp_path, monkeypatch, capsys):
    data = _image("ext4-inline")
    struct.pack_into("<I", data, 1024 + 28, struct.unpack_from("<I", data, 1024 + 24)[0] + 4)       # s_log_cluster_size
    path = tmp_path / "big.img"
    path.write_bytes(data)
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    cli.main(["info", str(path)])
    assert "ext4 with bigalloc" in capsys.readouterr().out


def test_an_ext_index_built_before_is_built_again_and_an_xfs_one_kept(tmp_path):
    image = fixturecopy.gunzip("ext2-full-directory.img.gz", tmp_path / "e.img")
    disk = LocalDisk(str(image))
    built = index.build_index(volumes(disk)[0], disk, tmp_path / "i.db", log=lambda *_: None)
    assert built.complete
    built.db.execute("UPDATE meta SET value = '2' WHERE key = 'unix_reader'")
    assert not built.complete
    built.db.execute("UPDATE meta SET value = 'xfs' WHERE key = 'fs_type'")
    assert built.complete
    built.db.close()
    disk.close()
