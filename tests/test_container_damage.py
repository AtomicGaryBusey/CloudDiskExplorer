"""Damaged disk image containers: an error or a note, never zeros or another place's bytes read as the disk's. Each
image is made here (dynamic_vhd and vhdx_image are tests/test_secreview_containers.py's builders) and damaged in the one
place under test; what qemu-img does with the same damage is given where it was tried (11.1.3, 2026-12-23)."""

import io
import plistlib
import struct
import uuid

import pytest

from cdexp import cli, qcow, udif, vdi, vhd, vhdx
from test_gui import env, server  # noqa: F401 (fixtures)
from test_secreview_containers import _dmg, _vhd_checksum, dynamic_vhd, vhdx_image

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
    assert "the end of the file holds no footer" in disk.describe() and "raw:PATH" in disk.describe()
    assert disk.read(2 * MB) == b"\x11" * (2 * MB)
    disk.seek(4 * MB - 512)
    with pytest.raises(vhd.VhdReadError, match="short read"):
        disk.read(512)
    disk.close()


def test_a_vhd_footer_that_fails_its_checksum_gives_way_to_its_copy(tmp_path):
    whole = _stored_vhd()
    whole[-512 + 48 + 5] ^= 0x10                    # the size, in the footer at the end alone
    disk = _open(tmp_path, whole)
    assert disk.size == 4 * MB and "the footer at the end fails its checksum: opened as a VHD by the copy" in disk.describe()
    disk.close()
    disk.close()


def _edited(name) -> bytes:
    """A cut dynamic VHD (whose start copy is therefore all there is) with one thing about the start wrong."""
    image = _stored_vhd()[:-600 * 1024]
    if name == "footer checksum":
        image[84] ^= 1
    elif name == "fixed":
        image[60:64] = struct.pack(">I", 2)
    elif name == "a partition table":               # the 55 AA of an MBR, and an entry
        image[446:462], image[510:512] = b"\0\0\0\0\x83\0\0\0" + struct.pack("<II", 8, 100), b"\x55\xaa"
    elif name == "header offset":
        struct.pack_into(">Q", image, 16, 1 << 63)
    elif name == "header signature":
        image[512] ^= 1
        _vhd_checksum(memoryview(image)[512:1536], 36)
    elif name == "header checksum":
        image[512 + 700] ^= 1
    elif name in ("table past the end", "empty table"):
        struct.pack_into(">Q" if name[0] == "t" else ">I", image, 512 + (16 if name[0] == "t" else 28),
                         len(image) - 4 if name[0] == "t" else 0)
        _vhd_checksum(memoryview(image)[512:1536], 36)
    if name != "footer checksum":
        _vhd_checksum(memoryview(image)[:512], 64)
    return bytes(image)


@pytest.mark.parametrize("name", ["footer checksum", "fixed", "a partition table", "header offset", "header signature",
                                  "header checksum", "table past the end", "empty table"])
def test_a_raw_disk_whose_first_sector_looks_like_a_footer_stays_raw(tmp_path, name):
    """The start alone, without everything it leads to, must not hide what the disk is."""
    image = _edited(name)
    disk = _open(tmp_path, image)
    assert disk.size == len(image) and not isinstance(disk, vhd.VhdDisk)
    disk.close()
    assert vhd.sparse_type(io.BytesIO(_edited("nothing"))) == vhd.DYNAMIC


def test_a_cut_differencing_vhd_opens_no_file_its_start_names(tmp_path):
    parent = dynamic_vhd(unique_id=bytes(range(16)))
    (tmp_path / "parent.vhd").write_bytes(parent)
    child = dynamic_vhd(parent_id=bytes(range(16)), locators=[(b"W2ru", ".\\parent.vhd")])
    disk = _open(tmp_path, child, "child.vhd")
    assert disk.parent is not None
    disk.close()
    with pytest.raises(SystemExit, match="its parent is not looked for from that; give it as chain:CHILD"):
        _open(tmp_path, child[:-512], "child.vhd")
    disk = cli.open_any(f"chain:{tmp_path / 'child.vhd'}+{tmp_path / 'parent.vhd'}")
    assert disk.read(512) == bytes(512) and "the end of the file holds no footer" in disk.describe()
    disk.close()


def test_raw_opens_a_containers_own_bytes(tmp_path):
    whole = bytes(_stored_vhd())
    _open(tmp_path, whole, "d.vhd").close()
    path = str(tmp_path / "d.vhd")
    disk = cli.open_any("raw:" + path)
    assert disk.size == len(whole) and disk.read(1 << 23) == whole
    disk.close()
    assert cli._local_identity("raw:" + path) != cli._local_identity(path)
    with pytest.raises(SystemExit, match="raw:PATH: a local image file"):
        cli.open_any("raw:https://example.test/d.vhd")


def test_raw_is_taken_by_the_gui_for_an_existing_file_only(server, tmp_path):  # noqa: F811
    path = tmp_path / "d.vhd"
    path.write_bytes(bytes(_stored_vhd()))
    server.json("POST", "/api/disks", {"name": "asraw", "url": f"raw:{path}"}, expect=201)
    server.json("POST", "/api/disks", {"name": "none", "url": f"raw:{path}x"}, expect=400)
    disk = cli.open_any(cli.resolve_source("asraw"))
    assert disk.size == path.stat().st_size
    disk.close()


# -- VHDX ---------------------------------------------------------------------------------------------------------

def _payload(state, mb):
    return mb << 20 | state


def _vhdx(**kw):
    return vhdx.VhdxDisk(io.BytesIO(vhdx_image(**kw)))


def test_a_vhdx_block_in_a_state_the_format_does_not_define_is_an_error():
    """States 4 and (with no parent) 7 read as zeros. qemu-img gives an I/O error for both."""
    for state in (4, 7):
        disk = _vhdx(bat={0: _payload(state, 4)}, blocks={4 * MB: b"\x55" * MB})
        with pytest.raises(vhdx.VhdxReadError, match=f"payload state {state}.*damaged"):
            disk.read(512)
        assert disk.data_ranges(0, MB) == [(0, MB)]     # a scan must not take it for a hole
    for state in (0, 1, 2, 3, 5):
        assert _vhdx(bat={0: _payload(state, 4)}, blocks={4 * MB: b"\x55" * MB}).read(MB) == bytes(MB)
    assert _vhdx(bat={0: _payload(6, 4)}, blocks={4 * MB: b"\x55" * MB}).read(MB) == b"\x55" * MB


def test_a_vhdx_block_stored_in_the_headers_is_an_error():
    with pytest.raises(vhdx.VhdxReadError, match="inside the file's headers"):
        _vhdx(bat={0: _payload(6, 0)}).read(512)


def test_a_vhdx_block_table_too_short_for_the_disk_is_refused():
    """Its blocks past the table read as zeros."""
    with pytest.raises(vhdx.VhdxError, match="the BAT region is 8 bytes, and a disk of 2097152 bytes needs 16"):
        _vhdx(size=2 * MB, bat_length=8)


@pytest.mark.parametrize("item,length", [(vhdx.FILE_PARAMETERS, 4), (vhdx.VIRTUAL_DISK_SIZE, 0),
                                         (vhdx.LOGICAL_SECTOR_SIZE, 2)])
def test_a_short_vhdx_metadata_item_is_refused_in_words(item, length):
    """It raised struct.error, which no caller expects."""
    image = bytearray(vhdx_image())
    at = image.index(item, MB)
    struct.pack_into("<I", image, at + 20, length)
    with pytest.raises(vhdx.VhdxError, match="metadata item of"):
        vhdx.VhdxDisk(io.BytesIO(bytes(image)))


def _child(bitmap_entry, total=6 * MB):
    parent = vhdx.VhdxDisk(io.BytesIO(vhdx_image(bat={0: _payload(6, 4)}, blocks={4 * MB: b"\x11" * MB})))
    linkage = "{" + str(uuid.UUID(bytes_le=bytes(range(16)))) + "}"
    ratio = (1 << 23) * 512 // MB
    image = vhdx_image(locator={"parent_linkage": linkage}, dwg=bytes(16 * [9]), total=6 * MB,
                       bat={0: _payload(7, 4), ratio: bitmap_entry},
                       blocks={4 * MB: b"\x22" * MB, 5 * MB: b"\x01" + bytes(MB - 1)})
    return vhdx.VhdxDisk(io.BytesIO(image[:total]), parent=parent)


def test_a_differencing_vhdx_whose_sector_bitmap_is_missing_is_an_error_not_the_parent():
    """The bitmap says which sectors are the child's. Without it (not present, or past the end of a cut file) the whole
    block was read from the parent: an older state of the disk, without a word."""
    assert _child(_payload(6, 5)).read(1024) == b"\x22" * 512 + b"\x11" * 512
    for entry in (_payload(0, 5), _payload(6, 0)):
        with pytest.raises(vhdx.VhdxReadError, match="its sector bitmap is not there"):
            _child(entry).read(1024)
    with pytest.raises(vhdx.VhdxReadError, match="short read at byte 5505024"):
        _child(_payload(6, 5), total=5 * MB + MB // 4).read(1024)


def test_a_vhdx_parent_locator_that_counts_more_than_it_holds_is_refused_in_words():
    image = bytearray(vhdx_image(locator={"parent_linkage": "{x}"}))
    struct.pack_into("<H", image, image.index(vhdx.VHDX_LOCATOR_TYPE, MB) + 18, 900)
    with pytest.raises(vhdx.VhdxError, match="with 900 entries: damaged"):
        vhdx.VhdxDisk(io.BytesIO(bytes(image)))


# -- qcow2 and VDI ------------------------------------------------------------------------------------------------

def _qcow2() -> bytearray:
    """1 MB in 64 KiB clusters, version 3: L1 at cluster 1, its L2 table at 2, one stored cluster at 3."""
    image = bytearray(4 << 16)
    struct.pack_into(">4sIQIIQIIQQIIQ", image, 0, b"QFI\xfb", 3, 0, 0, 16, MB, 0, 1, 1 << 16, 0, 0, 0, 0)
    struct.pack_into(">II", image, 96, 4, 104)
    struct.pack_into(">Q", image, 1 << 16, 1 << 63 | 2 << 16)
    struct.pack_into(">Q", image, 2 << 16, 1 << 63 | 3 << 16)
    image[3 << 16:] = b"\x33" * (1 << 16)
    return image


def test_a_qcow2_table_or_cluster_not_at_a_whole_cluster_is_an_error():
    """One flipped bit in an L1 entry gave zeros for all the table maps. QEMU marks such an image corrupt."""
    assert qcow.QcowDisk(io.BytesIO(bytes(_qcow2()))).read(1 << 16) == b"\x33" * (1 << 16)
    for table, what in ((1 << 16, "an L2 table"), (2 << 16, "cluster 0")):
        image = _qcow2()
        image[table + 6] ^= 0x10                    # 4096 bytes on
        image += bytes(1 << 16)                     # so nothing lies past the end
        disk = qcow.QcowDisk(io.BytesIO(bytes(image)))
        with pytest.raises(qcow.QcowReadError, match=f"{what} at byte .* not at a whole cluster"):
            disk.read(512)
        assert disk.data_ranges(0, MB) == [(0, MB)]


def _vdi() -> bytearray:
    image = bytearray(2 * MB)
    struct.pack_into("<II", image, 0x40, vdi.SIGNATURE, 0x10001)
    struct.pack_into("<II", image, 0x48, 0x190, 1)
    struct.pack_into("<II", image, 0x154, 512, MB)
    struct.pack_into("<QIIII", image, 0x170, MB, MB, 0, 1, 1)
    image[MB:] = b"\x44" * MB
    return image


def test_a_vdi_whose_map_or_data_is_not_at_a_whole_sector_is_refused():
    """A flipped bit there shifted every byte of the disk. QEMU refuses both."""
    assert vdi.VdiDisk(io.BytesIO(bytes(_vdi()))).read(MB) == b"\x44" * MB
    for field in (0x154, 0x158):
        image = _vdi()
        image[field] ^= 0x40
        with pytest.raises(vdi.VdiError, match="not both at a whole sector"):
            vdi.VdiDisk(io.BytesIO(bytes(image)))


# -- DMG ----------------------------------------------------------------------------------------------------------

def _dmg_with(edit) -> io.BytesIO:
    """A raw-chunk DMG (test_secreview_containers._dmg) whose chunk table `edit` changes."""
    data = _dmg(udif.RAW, 1).getvalue()
    plist = plistlib.loads(data[512:-512])
    entry = plist["resource-fork"]["blkx"][0]
    entry["Data"] = edit(bytearray(entry["Data"]))
    plist["resource-fork"]["blkx"].append({"Name": "y", "Data": bytes(_table(5))})
    xml, koly = plistlib.dumps(plist), bytearray(data[-512:])
    struct.pack_into(">Q", koly, 0xE0, len(xml))
    return io.BytesIO(data[:512] + xml + bytes(koly))


def _table(first) -> bytearray:
    table = bytearray(0xCC + 40)
    table[:4] = b"mish"
    struct.pack_into(">QQQ", table, 8, first, 1, 0)
    struct.pack_into(">I", table, 0xC8, 1)
    struct.pack_into(">IIQQQQ", table, 0xCC, udif.RAW, 0, 0, 1, 0, 512)
    return table


def test_a_dmg_with_a_damaged_chunk_table_is_refused():
    """A table without its magic was skipped, and its partition read as zeros."""
    assert udif.UdifDisk(_dmg_with(bytes)).read(512) == b"A" * 512
    with pytest.raises(udif.UdifError, match="chunk table 1 .* is damaged"):
        udif.UdifDisk(_dmg_with(lambda table: b"mosh" + bytes(table[4:])))
    with pytest.raises(udif.UdifError, match="chunk table 1 .* is damaged"):
        udif.UdifDisk(_dmg_with(lambda table: bytes(table[:-8])))


# -- split sets ---------------------------------------------------------------------------------------------------

def test_a_split_set_with_a_part_missing_in_the_middle_says_so(tmp_path):
    """It was read to the gap and passed for a whole, shorter disk."""
    for n in (1, 2, 4):
        (tmp_path / f"d.00{n}").write_bytes(bytes([n]) * 4096)
    disk = cli.open_any(str(tmp_path / "d.001"))
    assert disk.size == 8192 and "part d.003 is missing and d.004 is here, so only the 2 parts" in cli.image_format(disk)
    disk.close()
    (tmp_path / "d.002").unlink()
    disk = cli.open_any(str(tmp_path / "d.001"))
    assert disk.size == 4096 and "part d.002 is missing and d.004 is here, so only the 1 part before" in cli.image_format(disk)
    disk.close()
    for n in (2, 3):
        (tmp_path / f"d.00{n}").write_bytes(bytes([n]) * 4096)
    disk = cli.open_any(str(tmp_path / "d.001"))
    assert disk.size == 16384 and "INCOMPLETE" not in cli.image_format(disk)
    disk.close()
