"""cdexp/parttable.py: a partition table's own entries, the extended container and its EBR chain included (the MCP
server's round r1203, ask 13)."""

import io
import struct
import tarfile
from pathlib import Path

from cdexp import parttable

FIXTURES = Path(__file__).parent / "fixtures"


class Disk(io.BytesIO):
    @property
    def size(self):
        return len(self.getvalue())


def _entry(boot, kind, first, count):
    return struct.pack("<B3xB3xII", boot, kind, first, count)


def _mbr(entries) -> bytes:
    raw = bytearray(512)
    for i, e in enumerate(entries):
        raw[446 + 16 * i:446 + 16 * (i + 1)] = e
    raw[510:512] = b"\x55\xaa"
    return bytes(raw)


def _disk(sectors=4096, ebr_link_back=False) -> Disk:
    data = bytearray(sectors * 512)
    data[0:512] = _mbr([_entry(0x80, 0x07, 63, 937), _entry(0, 0x0F, 1000, 2000)])
    # EBR 1 at 1000: a logical partition 63 sectors in, then the link to EBR 2 at 1000 + 1000
    data[1000 * 512:1001 * 512] = _mbr([_entry(0, 0x83, 63, 500), _entry(0, 0x05, 1000, 600)])
    # EBR 2 at 2000: its logical partition, and either the end or a link back to EBR 1 (crafted)
    data[2000 * 512:2001 * 512] = _mbr([_entry(0, 0x0B, 63, 400)] + ([_entry(0, 0x05, 1000, 600)] if ebr_link_back
                                                                        else []))     # back to itself: a loop
    return Disk(bytes(data))


def test_mbr_entries_with_the_extended_container_and_each_ebr():
    table = parttable.read(_disk())
    assert table["scheme"] == "mbr" and table["notes"] == []
    got = [(e["in"], e["slot"], e["type"], e["start"] // 512, e["size"] // 512, e["extended"], e["boot"])
           for e in table["entries"]]
    assert got == [("MBR", 0, "0x07", 63, 937, False, True),
                   ("MBR", 1, "0x0f", 1000, 2000, True, False),            # the container itself
                   ("EBR at sector 1000", 0, "0x83", 1063, 500, False, False),
                   ("EBR at sector 1000", 1, "0x05", 2000, 600, True, False),   # the link down the chain
                   ("EBR at sector 2000", 0, "0x0b", 2063, 400, False, False)]


def _chains(signature=True) -> Disk:
    data = bytearray(8192 * 512)
    data[0:512] = _mbr([_entry(0, 0x05, 1000, 900), _entry(0, 0x83, 63, 500), _entry(0, 0x0F, 4000, 900)])
    data[1000 * 512:1001 * 512] = _mbr([_entry(0, 0x05, 100, 90), _entry(0, 0x83, 1, 9), _entry(0, 0x07, 20, 9)])
    data[1100 * 512:1101 * 512] = _mbr([_entry(0, 0x83, 1, 8)])
    data[4000 * 512:4001 * 512] = _mbr([_entry(0, 0x83, 1, 7)])
    if not signature:
        data[1000 * 512 + 510:1001 * 512] = bytes(2)
    return Disk(bytes(data))


def test_every_extended_partition_and_all_four_entries_of_an_ebr_are_listed():
    """Only the first extended partition was followed, and of an EBR only its first entry and a link in its second: a
    link in the first slot (which Linux follows) ended the list, and an entry in the third was in none."""
    got = [(e["in"], e["slot"], e["start"] // 512, e.get("second_extended"))
           for e in parttable.read(_chains())["entries"]]
    assert got[3:] == [("EBR at sector 1000", 0, 1100, None), ("EBR at sector 1000", 1, 1001, None),
                       ("EBR at sector 1000", 2, 1020, None), ("EBR at sector 1100", 0, 1101, None),
                       ("EBR at sector 4000", 0, 4001, True)]


def test_an_ebr_with_no_signature_is_listed_where_its_entries_make_sense():
    table = parttable.read(_chains(signature=False))
    assert [e["start"] // 512 for e in table["entries"] if e.get("no_signature")] == [1100, 1001, 1020]
    assert table["notes"] == ["no EBR signature at sector 1000: its entries are listed all the same"]
    data = bytearray(_chains().getvalue())
    data[1000 * 512:1001 * 512] = b"\x37" * 512
    table = parttable.read(Disk(bytes(data)))
    assert table["notes"] == ["no EBR signature at sector 1000: nothing there reads as partition entries"]
    assert len(table["entries"]) == 4                                   # the MBR's three, and the other chain's one


def test_an_ebr_chain_that_comes_back_is_followed_once():
    table = parttable.read(_disk(ebr_link_back=True))
    assert "the extended partition's chain comes back to sector 2000: followed once" in table["notes"]
    assert [e["in"] for e in table["entries"]].count("EBR at sector 2000") == 2


def test_an_entry_past_the_disks_end_is_marked():
    disk = bytearray(_disk().getvalue())
    disk[0:512] = _mbr([_entry(0, 0x07, 63, 10_000)])
    assert parttable.read(Disk(bytes(disk)))["entries"][0]["past_end"] is True


def test_gpt_entries_of_a_real_disk():
    """A GPT dynamic disk Windows Server 2008 R2 made (libldm's test data): its three entries, as written."""
    with tarfile.open(FIXTURES / "ldm" / "ldm-data.tar.xz") as tar:
        data = tar.extractfile("ldm-2008r2-spanned-2.img").read()
    table = parttable.read(Disk(data))
    assert table["scheme"] == "gpt"
    assert [(e["type"], e["name"], e["start"] // 512) for e in table["entries"]] == [
        ("5808c8aa-7e8f-42e0-85d2-e1e90434cfb3", "LDM metadata partition", 34),
        ("e3c9e316-0b5c-4db8-817d-f92df00215ae", "Microsoft reserved partition", 2082),
        ("af9b60a0-1431-4f62-bc68-3311714a69ad", "LDM data partition", 65570)]


def test_no_table_is_none():
    assert parttable.read(Disk(b"\0" * 4096)) == {"scheme": None, "entries": [], "notes": []}


def test_the_api_gives_the_table(tmp_path, monkeypatch, fat_image):
    import threading

    from cdexp import cli
    from cdexp.gui.server import make_server
    from test_gui import Client

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    httpd, app = make_server(0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        client = Client(app.port, app.token)
        client.json("POST", "/api/disks", {"name": "t", "url": str(fat_image)}, expect=201)
        info = client.json("GET", "/api/disks/t")
        assert info["partition_table"]["scheme"] == "mbr" and info["partition_table"]["entries"][0]["in"] == "MBR"
        assert "partition-table" in client.json("GET", "/api/info")["features"]
    finally:
        httpd.shutdown()
        httpd.server_close()
        app.library.close()


def test_a_file_system_on_the_whole_disk_is_no_partition_table():
    """The MCP server's round r1204: a whole-disk exFAT USB drive (Digital Corpora's tracy-external, 2012-07-03) read
    as four MBR partitions of type 0xF4, all past the disk's end: its boot sector ends in 55 AA too, and exFAT fills
    the boot code with F4. Sector 0 as an exFAT, NTFS or FAT boot sector is no table; a real MBR still is one."""
    def boot(oem: bytes, at: int = 3) -> bytes:
        sector = bytearray(b"\xf4" * 512)
        sector[0:3] = b"\xeb\x76\x90"
        sector[at:at + len(oem)] = oem
        sector[510:512] = b"\x55\xaa"
        return bytes(sector) + bytes(4096)
    for sector, what in ((boot(b"EXFAT   "), "an exFAT"), (boot(b"NTFS    "), "an NTFS"),
                         (boot(b"FAT32   ", 0x52), "a FAT"), (boot(b"FAT16", 0x36), "a FAT")):
        found = parttable.read(Disk(sector))
        # listed all the same (the commit security review of adf8bf41: a name anyone can write hid them), flagged
        assert found["scheme"] == "mbr" and len(found["entries"]) == 4
        assert all(e["likely_boot_code"] and e["past_end"] for e in found["entries"])
        assert found["notes"][0].startswith(f"sector 0 is {what} boot sector (a file system on the whole disk), and "
                                            f"every MBR entry starts at 0 or runs past the disk's end")
    # a real MBR with an exFAT name written over its boot code: its partitions stay listed as partitions
    disguised = bytearray(_disk().getvalue())
    disguised[0:3], disguised[3:11] = b"\xeb\x76\x90", b"EXFAT   "
    found = parttable.read(Disk(bytes(disguised)))
    assert found["entries"] == parttable.read(_disk())["entries"]
    assert "both readings are possible" in found["notes"][-1]
    assert parttable.read(_disk())["scheme"] == "mbr"                    # an MBR's boot code is none of these


def test_a_gpt_partitions_volume_includes_its_last_sector():
    """A GPT entry's last LBA is inclusive. dissect.volume left each partition one sector short (fox-it/dissect.volume
    #79), so its last sector could not be read (an NTFS boot sector's backup, ZFS's last labels): partfix sizes
    each from the entry. Windows Server 2008 R2's LDM metadata partition is the 1 MiB Windows makes it."""
    from cdexp import disk

    with tarfile.open(FIXTURES / "ldm" / "ldm-data.tar.xz") as tar:
        data = tar.extractfile("ldm-2008r2-spanned-2.img").read()
    table = parttable.read(Disk(data))
    vols = [v for v in disk.volumes(Disk(data), detect=False) if v.label.isdigit()]
    assert [(v.offset, v.size) for v in vols] == [(e["start"], e["size"]) for e in table["entries"]]
    assert vols[0].size == 1 << 20


def test_a_4kn_gpt_disk_is_read_as_gpt_in_4096_byte_sectors():
    """The engineering review's D-501: the table assumed 512-byte sectors, so a 4Kn GPT disk (its header at 4096) was
    not shown as GPT. Its header is found at 4096 and its blocks counted in 4096-byte sectors; a 512-byte one reads as
    before."""
    import uuid

    def gpt_disk(sector: int) -> Disk:
        data = bytearray(sector * 1024)
        data[0:512] = _mbr([_entry(0, 0xEE, 1, 1023)])
        header = bytearray(92)
        header[0:8] = b"EFI PART"
        struct.pack_into("<QII", header, 72, 2, 1, 128)          # entries at LBA 2, one of 128 bytes
        data[sector:sector + 92] = header
        entry = uuid.UUID("0fc63daf-8483-4772-8e79-3d69d8477de4").bytes_le + uuid.uuid4().bytes_le \
            + struct.pack("<QQQ", 256, 511, 0) + "data".encode("utf-16-le")
        data[2 * sector:2 * sector + len(entry)] = entry
        return Disk(bytes(data))
    for sector in (512, 4096):
        table = parttable.read(gpt_disk(sector))
        (part,) = table["entries"]
        assert table["scheme"] == "gpt" and (part["start"], part["size"]) == (256 * sector, 256 * sector), sector
        assert ("GPT header at 4096" in " ".join(table["notes"])) == (sector == 4096)


def test_a_hybrid_mbr_lists_the_gpts_partitions_too(tmp_path):
    """A hybrid MBR (a Mac with Boot Camp; gdisk's "h") names some partitions beside its protective entry. Sizing GPT
    entries by their last LBA (above) asked the same of the MBR's own, which have none: the GPT was given up, and only
    the MBR's partitions were listed, "not fully readable"."""
    import uuid

    from cdexp import disk

    data = bytearray(512 * 4096)
    data[0:512] = _mbr([_entry(0, 0xEE, 1, 99), _entry(0x80, 0x0C, 3000, 500)])
    data[512:604] = struct.pack("<8sIIIIQQQQ16sQIII", b"EFI PART", 0x10000, 92, 0, 0, 1, 4095, 34, 4062, bytes(16), 2,
                                128, 128, 0)
    for slot, first, last in ((0, 100, 1999), (1, 2000, 2999), (2, 3000, 3499)):
        data[1024 + 128 * slot:1024 + 128 * slot + 56] = uuid.UUID(int=1).bytes_le + uuid.UUID(
            int=slot + 2).bytes_le + struct.pack("<QQQ", first, last, 0)
    vols = disk.volumes(Disk(bytes(data)), detect=False)
    assert [(v.offset // 512, v.size // 512) for v in vols] == [(100, 1900), (2000, 1000), (3000, 500), (3000, 500)]
    assert not any("not fully readable" in v.description for v in vols)
