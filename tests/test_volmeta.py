"""Volume metadata (cdexp/volmeta.py; `cdexp volinfo`, GET .../metadata): what each file system records about itself,
against volumes made by each file system's own formatter with known values (tests/fixtures/make-volmeta.sh: macOS's
newfs_msdos, newfs_exfat, newfs_udf and hdiutil, mke2fs, xorriso; UUIDs as diskutil reports them), and the notes for
edited copies."""

import gzip
import io
import json
import random
import struct
import tarfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from cdexp import cli, volmeta
from cdexp.disk import get_volume, open_source
from test_gui import LUKS_PASSPHRASE, env, luks_disk, luks_image, server, vol_url  # noqa: F401 (fixtures)
import fixturecopy

FIXTURES = Path(__file__).parent / "fixtures"
EXPECTED = json.loads((FIXTURES / "volmeta.json").read_text(encoding="utf-8"))
LABELS = {"apfs.img": "0:apfs0"}


@pytest.fixture(scope="module")
def images(tmp_path_factory):
    folder = tmp_path_factory.mktemp("volmeta")
    with tarfile.open(FIXTURES / "volmeta.tar.xz") as tar:
        tar.extractall(folder, filter="data")
    return folder


def _meta(path: Path, label: str = "auto") -> dict:
    disk = open_source(str(path))
    try:
        return volmeta.read(get_volume(disk, label))
    finally:
        disk.close()


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_each_formatters_values(images, name):
    meta = _meta(images / name, LABELS.get(name, "auto"))
    for key, value in EXPECTED[name].items():
        assert meta["fields"].get(key) == value, (name, key, meta)
    # The formatters' volumes are empty: only FSInfo's "all but empty" note may be there.
    assert all(note.startswith("FSInfo says") for note in meta["notes"]), meta["notes"]


def test_what_else_is_read(images):
    fat32 = _meta(images / "fat32.img")["fields"]
    assert fat32["fsinfo_free_clusters"] and fat32["oem_name"] == "BSD  4.4" and fat32["hidden_sectors"] == 0
    udf = _meta(images / "udf.img")["fields"]
    assert udf["domain"] == "*OSTA UDF Compliant" and udf["udf_revision"] == "2.01"
    assert udf["recorded"].endswith("Z") and udf["files"] == 0 and udf["directories"] == 1
    assert (udf["live_files"], udf["live_directories"]) == (0, 1)      # an empty disc: they agree, so no note
    assert not any("the tree has" in n for n in _meta(images / "udf.img")["notes"])
    hfs = _meta(images / "hfs.img")["fields"]
    assert hfs["last_mounted_by"] == "Mac OS X (journaled)" and "journaled" in hfs["attributes"]
    assert "Z" not in hfs["created_local"]          # local time, no offset (TN1150)
    apfs = _meta(images / "apfs.img", "0:apfs0")["fields"]
    assert apfs["formatted_by"]["by"].startswith("newfs_apfs") and apfs["modified_by"]
    iso = _meta(images / "test.iso")["fields"]
    assert iso["created_utc_offset"] is not None and iso["label"] == "ISOVOL"
    ext = _meta(images / "ext4.img")["fields"]
    assert "has_journal" in ext["features_compat"] and "extents" in ext["features_incompat"]


def test_fat_and_exfat_layout_offsets(images):
    """Where the FAT, the root directory and the data area (exFAT: the cluster heap) start, in bytes, as the readers
    that open the files place them, so a cluster number from fat-orphans or exfat-deleted can be turned into an
    offset (MCP round 11)."""
    from cdexp import fatdeleted

    for name in ("fat12.img", "fat16.img", "fat32.img"):
        disk = open_source(str(images / name))
        try:
            volume = get_volume(disk, "auto")
            fields = volmeta.read(volume)["fields"]
            fs = volume.fs
            assert fields["data_area_offset"] == fatdeleted.cluster_offset(fs, 2), name
            assert fields["bytes_per_cluster"] == fs.cluster_size
            assert fields["fat_offset"] == fields["reserved_sectors"] * fields["bytes_per_sector"]
            assert (fields["root_directory_offset"] is None) == (fields["subtype"] == "FAT32"), name
        finally:
            disk.close()
    disk = open_source(str(images / "exfat.img"))
    try:
        volume = get_volume(disk, "auto")
        fields = volmeta.read(volume)["fields"]
        assert fields["cluster_heap_offset"] == volume.fs.heap == volume.fs.cluster_offset(2)
        assert fields["fat_offset"] == volume.fs.fat and fields["fat_length_bytes"] > 0
    finally:
        disk.close()


def test_fat32_mirroring_and_the_active_fat(images, tmp_path):
    """BPB_ExtFlags (the MCP server, 2026-11-19): with mirroring off and another FAT kept current, what cdexp reads
    from FAT 1 can be stale, and the metadata says so."""
    data = bytearray((images / "fat32.img").read_bytes())
    path = tmp_path / "fat32.img"
    path.write_bytes(data)
    fields = _meta(path)
    assert fields["fields"]["fat_mirroring"] is True and fields["fields"]["active_fat"] is None
    assert not any("mirroring is turned off" in n for n in fields["notes"])
    struct.pack_into("<H", data, 40, 0x81)           # mirroring off, FAT 2 the active one
    path.write_bytes(data)
    fields = _meta(path)
    assert fields["fields"]["fat_mirroring"] is False and fields["fields"]["active_fat"] == 1
    assert any("FAT 2 is the one kept current: cdexp reads that one" in n for n in fields["notes"])
    struct.pack_into("<H", data, 40, 0x80)           # off, FAT 1 the active one: nothing to warn of
    path.write_bytes(data)
    fields = _meta(path)
    assert fields["fields"]["active_fat"] == 0 and not any("kept current" in n for n in fields["notes"])


def test_ntfs_label_version_and_a_dirty_volume(tmp_path):
    data = bytearray(gzip.decompress((FIXTURES / "ntfs-meta.img.gz").read_bytes()))
    path = tmp_path / "ntfs.img"
    path.write_bytes(data)
    meta = _meta(path)["fields"]
    assert meta["label"] == "meta" and meta["version"] == "3.1" and meta["volume_flags"] == []   # mkntfs -L meta
    assert meta["serial"] == f"{int(meta['serial_64'], 16) & 0xFFFFFFFF:08X}"[:4] + "-" + meta["serial_64"][-4:]
    assert meta["backup_boot_sector_matches"] is True
    # Set $Volume's dirty flag: in $VOLUME_INFORMATION, record 3 of the MFT.
    bps, spc = struct.unpack_from("<HB", data, 11)
    mft = struct.unpack_from("<Q", data, 48)[0] * bps * spc
    record = mft + 3 * 1024
    at = struct.unpack_from("<H", data, record + 20)[0]
    while struct.unpack_from("<I", data, record + at)[0] != 0x70:
        at += struct.unpack_from("<I", data, record + at + 4)[0]
    flags = record + at + struct.unpack_from("<H", data, record + at + 20)[0] + 10
    assert (flags - record) % 512 < 510         # not a fixup position
    data[flags] |= 1
    struct.pack_into("<I", data, 28, 63)        # and hidden sectors that are not where the volume is
    data[-512:] = data[:512]                    # the backup boot sector kept equal
    path.write_bytes(data)
    meta = _meta(path)
    assert meta["fields"]["volume_flags"] == ["dirty"]
    assert any("marked dirty" in n for n in meta["notes"]) and any("hidden sectors (63)" in n for n in meta["notes"])


def _edit(images, tmp_path, name, edit) -> Path:
    data = bytearray((images / name).read_bytes())
    edit(data)
    path = tmp_path / name
    path.write_bytes(data)
    return path


def _label_entry(data) -> int:
    """The byte offset of a FAT12/16 root directory's volume label entry, from the boot sector's geometry."""
    bps, _, reserved, nfats, _, _, _, fatsz = struct.unpack_from("<HBHBHHBH", data, 11)
    at = (reserved + nfats * fatsz) * bps
    while data[at + 11] == 0x0F or not data[at + 11] & 0x08:
        at += 32
    return at


def test_fat_notes(images, tmp_path):
    def fat16(data):
        entry = _label_entry(data)
        data[entry:entry + 11] = b"OTHERLABEL "
        data[entry + 32:entry + 64] = bytes([0xE5]) + b"LDLABEL   " + bytes([0x08]) + bytes(20)
        data[54:62] = b"FAT32   "
    notes = " | ".join(_meta(_edit(images, tmp_path, "fat16.img", fat16))["notes"])
    assert "'OTHERLABEL' (the one Windows shows) is not the boot sector's 'SIXTEEN'" in notes
    assert "'?LDLABEL'" in notes and "says 'FAT32'" in notes and "it is FAT16" in notes

    def fat32(data):
        data[6 * 512 + 3] ^= 0xFF          # the backup boot sector's OEM name
    notes = _meta(_edit(images, tmp_path, "fat32.img", fat32))["notes"]
    assert any("backup boot sector (sector 6) differs" in n and "at byte 3" in n for n in notes)


def test_exfat_notes(images, tmp_path):
    def flags_only(data):
        data[106] |= 2                      # dirty: outside the checksum, and only in the main copy
    meta = _meta(_edit(images, tmp_path, "exfat.img", flags_only))
    assert meta["fields"]["dirty"] is True and meta["fields"]["boot_checksum_ok"] is True
    assert meta["notes"] == ["the volume is marked dirty: it was not unmounted cleanly (or was in use when imaged)"]

    def code(data):
        data[200] ^= 0xFF                   # boot code: inside the checksum, main copy only
    meta = _meta(_edit(images, tmp_path, "exfat.img", code))
    assert meta["fields"]["boot_checksum_ok"] is False
    assert any("checksum does not check" in n for n in meta["notes"])
    assert any("backup boot region differs from the main one in 1 bytes, the first at byte 200" in n
               for n in meta["notes"])


def test_ext_free_space_from_the_superblock():
    """The cdexp MCP server's round 33: free blocks (and reserved blocks and free inodes) from the superblock, as
    dumpe2fs -h gives them for linux-ext4.img (made by mkfs.ext4 and Linux's ext4 driver): 933 of 2048 blocks of
    1024 bytes free, 102 reserved, 43 inodes free."""
    raw = gzip.decompress((FIXTURES / "linux-ext4.img.gz").read_bytes())
    volume = SimpleNamespace(fh=io.BytesIO(raw), fs=SimpleNamespace(fh=io.BytesIO(raw)))
    fields, notes = {}, []
    volmeta._ext(volume, fields, notes)
    assert {k: fields[k] for k in ("block_size", "blocks", "free_blocks", "reserved_blocks", "free_inodes",
                                   "free_bytes")} == {"block_size": 1024, "blocks": 2048, "free_blocks": 933,
                                                      "reserved_blocks": 102, "free_inodes": 43, "free_bytes": 955392}
    assert notes == [] and fields["clean_unmount"] is True     # unmounted cleanly: no note about lazy counts
    data = bytearray(raw)
    struct.pack_into("<H", data, 1024 + 58, 0)          # s_state: not clean
    fields, notes = {}, []
    held = io.BytesIO(bytes(data))
    volmeta._ext(SimpleNamespace(fh=held, fs=SimpleNamespace(fh=held)), fields, notes)
    assert any("not unmounted cleanly, so they can be behind" in n for n in notes)
    assert fields["clean_unmount"] is False              # as a field too (the MCP server's list, 2026-12-19, item 8)


def test_ext_c_strings_end_at_their_nul_and_keep_what_follows(images, tmp_path):
    """s_last_mounted and s_volume_name are C strings: "/" written over "/target" leaves "/\\0arget". The value ends at
    the NUL; the earlier value's tail is kept as residue, not run into it (the MCP server's round r1110, item 4)."""
    def shorter(data):
        data[1024 + 136:1024 + 200] = b"/\0arget".ljust(64, b"\0")
        data[1024 + 120:1024 + 136] = b"ab\0cdef".ljust(16, b"\0")
    fields = _meta(_edit(images, tmp_path, "ext4.img", shorter))["fields"]
    assert fields["last_mounted_on"] == "/" and fields["last_mounted_on_residue"] == "arget"
    assert fields["label"] == "ab" and fields["label_residue"] == "cdef"
    clean = _meta(images / "ext4.img")["fields"]
    assert "last_mounted_on_residue" not in clean and "label_residue" not in clean


def test_ext_and_udf_notes(images, tmp_path):
    def recover(data):
        data[1024 + 96] |= 0x4              # needs_recovery
    notes = _meta(_edit(images, tmp_path, "ext4.img", recover))["notes"]
    assert any("journal needs recovery" in n for n in notes)

    def opened(data):
        for block in range(0, len(data), 2048):
            if struct.unpack_from("<H", data, block)[0] == 9 and \
                    (sum(data[block:block + 4]) + sum(data[block + 5:block + 16])) & 0xFF == data[block + 4]:
                struct.pack_into("<I", data, block + 28, 0)
    meta = _meta(_edit(images, tmp_path, "udf.img", opened))
    assert meta["fields"]["integrity"] == "open" and any("says open" in n for n in meta["notes"])


def test_damaged_structures_never_raise(images):
    """Random bytes in the first sectors: read() reports what it could, never raises (or hangs)."""
    rng = random.Random(7)
    for name, fs_type in (("fat12.img", "fat"), ("fat32.img", "fat"), ("exfat.img", "exfat"), ("ext4.img", "ext"),
                          ("udf.img", "udf"), ("test.iso", "iso9660"), ("hfs.img", "hfs")):
        base = (images / name).read_bytes()
        for _ in range(60):
            data = bytearray(base)
            for _ in range(rng.randint(1, 40)):
                spot = rng.choice((rng.randrange(0, 2048), rng.randrange(0, 40 * 2048 if fs_type in ("udf", "iso9660")
                                                                         else 4096)))
                data[spot] = rng.randrange(256)
            volume = SimpleNamespace(fs_type=fs_type, fh=io.BytesIO(bytes(data)), fs=None, offset=0, size=len(data),
                                     label="0")
            meta = volmeta.read(volume)
            assert set(meta) == {"fs_type", "fields", "notes"}


def test_cli_escapes_what_the_volume_says(images, tmp_path, env, capsys):
    def control(data):
        entry = _label_entry(data)
        data[entry:entry + 11] = b"EVIL\x1b[2J   "
    path = _edit(images, tmp_path, "fat12.img", control)
    cli.main(["volinfo", str(path)])
    out = capsys.readouterr().out
    assert "\x1b" not in out and "EVIL\\x1b[2J" in out and "subtype:" in out
    cli.main(["volinfo", "--json", str(path)])
    assert json.loads(capsys.readouterr().out)["fields"]["label"] == "EVIL\x1b[2J"
    cli.main(["volinfo", "-v", "at:0", str(images / "fat12.img")])
    assert "FLOPPYLBL" in capsys.readouterr().out


def test_gui_metadata_route(server, images, luks_disk):
    server.json("POST", "/api/disks", {"name": "f", "url": str(images / "fat32.img")}, expect=201)
    meta = server.json("GET", vol_url("f", "0", "metadata"))
    assert meta["volume"] == "0" and meta["fs_type"] == "fat" and meta["fields"]["serial"] == "CAFE-1234"
    assert server.json("GET", vol_url("f", "at:0", "metadata"))["fields"]["label"] == "THIRTYTWO"
    response, _ = server.request("GET", vol_url("f", "7", "metadata"))
    assert response.status == 404
    response, raw = server.request("GET", vol_url("enc", "0", "metadata"))
    assert response.status == 423 and b"locked" in raw
    server.json("POST", vol_url("enc", "0", "unlock"), {"passphrase": LUKS_PASSPHRASE, "save": False})
    assert server.json("GET", vol_url("enc", "0", "metadata"))["fs_type"] == "ext"
    assert "volume-metadata" in server.json("GET", "/api/info")["features"]


def test_fat_labels_in_hex(images):
    """volinfo gives the FAT labels' bytes as stored (MCP round 7: rm#2's "IAMAN $_@"), which a label's text can hide
    (code page, trailing spaces)."""
    fields = _meta(images / "fat32.img")["fields"]
    assert fields["boot_sector_label_hex"] == fields["boot_sector_label"].ljust(11).encode("cp437").hex(" ")
    assert fields["label_hex"] == fields["label"].ljust(11).encode("cp437").hex(" ")


def test_udf_partition_past_the_image(images, tmp_path):
    """A UDF partition longer than the image is flagged; on a write-once disc (a VAT) that is the blank media, not
    lost data (rm#3: a CD-R's partition spans 736 MB, the image 107 MB)."""
    data = (images / "udf.img").read_bytes()
    short = tmp_path / "short.img"
    short.write_bytes(data[:len(data) // 2])                # half its partition is past the end now
    meta = _meta(short)
    assert any("past the end of the image" in n and "imaged short" in n and "write-once" not in n
               for n in meta["notes"])
    assert not any("past the end" in n for n in _meta(images / "udf.img")["notes"])
    data = bytearray(gzip.decompress((FIXTURES / "optical-vat.img.gz").read_bytes()))
    at = next(i for i in range(0, len(data), 2048) if data[i:i + 2] == b"\x05\x00" and
              (sum(data[i:i + 4]) + sum(data[i + 5:i + 16])) & 0xFF == data[i + 4])   # the partition descriptor
    struct.pack_into("<I", data, at + 192, 400_000)                         # a CD-R's whole blank media
    vat = tmp_path / "vat.img"
    vat.write_bytes(bytes(data))
    notes = _meta(vat)["notes"]
    assert any("past the end of the image" in n and "a write-once disc" in n for n in notes), notes


def test_fat_label_entry_time(images, tmp_path):
    """The root directory's label entry keeps when it was written, often the only trace of a format (MCP round 12:
    rm#2's label entry, 2015-03-24 17:02:36, decoded by hand)."""
    data = bytearray((images / "fat32.img").read_bytes())
    label = _meta(images / "fat32.img")["fields"]["label"].ljust(11).encode("cp437")
    at = next(i for i in range(0, len(data), 32) if data[i:i + 11] == label and data[i + 11] & 0x08)
    struct.pack_into("<HH", data, at + 22, 0x8852, 0x4678)      # rm#2's DOS time and date
    edited = tmp_path / "fat32.img"
    edited.write_bytes(bytes(data))
    read = _meta(edited)
    assert read["fields"]["label_written_local"] == "2015-03-24 17:02:36"
    # its meaning beside it (the MCP server's round r1224): the writer's clock, no zone, and not only the format's
    basis = read["fields"]["label_written_basis"]
    assert "no zone (not UTC)" in basis and "relabelling" in basis


def test_a_udf_time_is_given_on_both_clocks_and_says_which():
    """The cdexp MCP server's round 31: `recorded` in UTC (Z) beside `recorded_utc_offset` read as "UTC or local?".
    KEY_local now gives the recorder's own clock with that offset (the Data Leakage CD: stamped at -04:00)."""
    import struct as _struct

    from cdexp import volmeta

    def stamp(kind, tz):
        return _struct.pack("<HhBBBBBBBB", kind << 12 | (tz & 0x0FFF), 2015, 3, 24, 16, 53, 17, 0, 0, 0)
    fields = {}
    volmeta._put_time(fields, "recorded", stamp(1, -240))
    assert fields == {"recorded": "2015-03-24T20:53:17Z", "recorded_utc_offset": "-04:00",
                      "recorded_local": "2015-03-24T16:53:17-04:00"}
    fields = {}
    volmeta._put_time(fields, "recorded", stamp(1, -2047))       # no offset recorded: the recorder's clock alone
    assert fields == {"recorded": "2015-03-24T16:53:17", "recorded_utc_offset": None,
                      "recorded_local": "2015-03-24T16:53:17"}


def test_serials_as_windows_reads_them(tmp_path):
    """NTFS, FAT32 and exFAT volumes Windows made (tests/fixtures/make-serials-windows.ps1): each serial as `vol`
    shows it, and NTFS's 64-bit serial as `fsutil fsinfo ntfsinfo` does (TODO: "NTFS's serial checked only against
    the boot sector's bytes, not yet against Windows' own vol")."""
    expected = json.loads((FIXTURES / "serials-windows.json").read_text(encoding="utf-8"))
    path = tmp_path / "serials.vhd"
    fixturecopy.unpack(FIXTURES / "serials-windows.vhd.gz", path)
    for label in ("0", "1", "2"):
        meta = _meta(path, label)["fields"]
        assert {k: meta[k] for k in expected[label]} == expected[label], label


def test_ls_of_a_fat_root_says_its_label_entry_is_not_listed(images, env, capsys, server):
    """The MCP server's round r1110c, item 5: a FAT root's listing left out the volume label entry and said nothing,
    so the label showed only in volinfo. A note on the root's listing names it (and deleted label entries)."""
    image = images / "fat12.img"
    cli.main(["ls", str(image), "/"])
    said = capsys.readouterr().err
    assert "the root directory also holds a volume label entry, 'FLOPPYLBL'" in said and "are not listed" in said
    server.json("POST", "/api/disks", {"name": "f", "url": str(image)}, expect=201)
    label = server.json("GET", "/api/disks/f")["volumes"][0]["label"]
    job = server.json("POST", vol_url("f", label, "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    response, _ = server.request("GET", vol_url("f", label, "ls", path="/"))
    from urllib.parse import unquote

    assert "a volume label entry, 'FLOPPYLBL'" in unquote(response.getheader("X-Cdexp-Note") or "")
    assert cli.fat_label_note(types_ns(fs_type="ext"), {"kind": "dir", "path": "/"}) is None


def types_ns(**kw):
    return SimpleNamespace(**kw)


def test_the_fat_kept_current_is_the_one_read(fat_image, tmp_path, capsysbinary, monkeypatch):
    """FAT32 with mirroring off keeps only the FAT that BPB_ExtFlags names current; cdexp read FAT 1 whatever it said,
    so with FAT 2 current a file's chain came from a stale copy (read from 2026-12-03). Here /big.bin's chain is
    cleared in FAT 1 only, and FAT 2 is named current: the file reads whole. With mirroring on, FAT 1 is read and
    the file is cut short (its chain ends at once), which shows the copy chosen is what decides."""
    from cdexp import cli

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    original = fat_image.read_bytes()
    start = struct.unpack_from("<I", original, 446 + 8)[0] * 512           # the MBR's first partition
    boot = original[start:start + 512]
    reserved, = struct.unpack_from("<H", boot, 14)
    fat_sectors, = struct.unpack_from("<I", boot, 36)
    bps, = struct.unpack_from("<H", boot, 11)
    fat1 = start + reserved * bps
    cli.main(["cat", str(fat_image), "/big.bin"])
    want = capsysbinary.readouterr().out
    assert len(want) == 3 * 1024 * 1024 + 123
    data = bytearray(original)
    fat2 = fat1 + fat_sectors * bps
    assert data[fat1:fat2] == data[fat2:fat2 + fat_sectors * bps]          # mirrored to begin with
    changed = 0
    for at in range(fat1 + 3 * 4, fat2, 4):                                 # every chain link in FAT 1: an end mark
        value, = struct.unpack_from("<I", data, at)
        if 2 <= value & 0x0FFFFFFF < 0x0FFFFFF0:
            struct.pack_into("<I", data, at, 0x0FFFFFFF)
            changed += 1
    assert changed > 100
    for flags, whole in ((0x81, True), (0x00, False)):
        struct.pack_into("<H", data, start + 40, flags)
        path = tmp_path / f"stale-{flags:02x}.img"
        path.write_bytes(bytes(data))
        try:
            cli.main(["cat", str(path), "/big.bin"])
        except SystemExit:
            pass
        got = capsysbinary.readouterr().out
        assert (got == want) is whole, flags


def test_btrfs_subvolumes(tmp_path):
    """Btrfs (2026-12-03): the superblock's facts and every subvolume, with its path from the top level, whether it
    is read-only (the snapshot) and which is the default, and how cdexp's listing places them when the default is
    not the top level (as snapper sets it)."""
    path = fixturecopy.gunzip("btrfs-snapper.img.gz", tmp_path / "s.img")
    meta = _meta(path)
    fields = meta["fields"]
    assert meta["fs_type"] == "btrfs"
    assert fields["uuid"] == "c43e9dc0-b6f3-4ede-a293-a13312ca00e7" and fields["checksum"] == "crc32c"
    assert (fields["sector_size"], fields["node_size"], fields["devices"]) == (4096, 16384, 1)
    assert fields["default_subvolume"] == 256
    assert (fields["subvolume_5"], fields["subvolume_5_state"]) == ("/", "top level")
    assert (fields["subvolume_256"], fields["subvolume_256_state"]) == ("/@", "default")
    assert (fields["subvolume_257"], fields["subvolume_257_state"]) == ("/.snapshots/1/snapshot", "read-only")
    assert any("cdexp lists the default subvolume (256) at /" in note for note in meta["notes"])
    plain = _meta(fixturecopy.gunzip("btrfs-subvols.img.gz", tmp_path / "p.img"))
    assert (plain["fields"]["subvolume_256"], plain["fields"]["subvolume_256_state"]) == ("/archive", "read-only")
    assert (plain["fields"]["subvolume_257"], plain["fields"]["subvolume_257_state"]) == ("/home", "read-write")
    assert not any("cdexp lists the default" in note for note in plain["notes"])


def test_udf_counts_are_the_writers_and_the_live_tree_is_counted_beside_them(tmp_path):
    """The MCP server's round r1218 (DL rm#3): volinfo said 0 files for a disc with 3 live. The integrity descriptor's
    counts are what its last writer stored; the live tree's counts stand beside them, with a note when they differ."""
    image = tmp_path / "rm3.img"
    image.write_bytes(gzip.decompress((Path(__file__).parent / "fixtures" / "udf-history-rm3.img.gz").read_bytes()))
    meta = _meta(image)
    fields = meta["fields"]
    assert (fields["files"], fields["directories"]) == (0, 1)
    assert (fields["live_files"], fields["live_directories"]) == (3, 1)
    assert "integrity descriptor" in fields["counts_from"]
    assert any("records 0 files and 1 directories; the tree has 3 live files" in n for n in meta["notes"])


def test_a_volume_at_an_offset_says_which_partitions_lie_over_it(monkeypatch):
    """The MCP server's round r1221: an old FAT at:16384 gave its old free count, and how much of it the current
    partition lay over was worked out from check-disk. A volume read at an offset now names the listed partitions
    over it and their share, as where they may have written, not as what they wrote."""
    import types

    from cdexp import disk as disk_module, volmeta

    parts = [types.SimpleNamespace(label="0", offset=1 << 20, size=4 << 20),
             types.SimpleNamespace(label="1", offset=64 << 20, size=1 << 20)]
    monkeypatch.setattr(disk_module, "volumes", lambda disk, detect=False: parts)
    old = types.SimpleNamespace(label="at:16384", offset=16384, size=2 << 20, fs_type=None)
    meta = volmeta.read(old, object())
    assert meta["fields"]["listed_partitions_over_it"] == [{"partition": "0", "from": (1 << 20) - 16384,
                                                             "bytes": 16384 + (1 << 20)}]
    assert meta["fields"]["bytes_under_listed_partitions"] == 16384 + (1 << 20)
    assert any("may have written over it. Which bytes they did write is not known" in n for n in meta["notes"])
    # a listed volume, or no disk given: nothing said
    assert "listed_partitions_over_it" not in volmeta.read(types.SimpleNamespace(**{**vars(old), "label": "0"}),
                                                           object())["fields"]
    assert "listed_partitions_over_it" not in volmeta.read(old)["fields"]


def test_a_linux_swap_area_is_named_not_left_as_no_file_system(tmp_path):
    """The MCP server's round r1215: a Linux swap volume showed fs_type null with no word. Its header is read: the
    page size, pages, UUID and label, and a hibernation image named (the memory it was hibernated with)."""
    import io
    import struct
    import uuid
    from types import SimpleNamespace

    from cdexp import volmeta
    from cdexp.disk import describe_swap

    def area(page: int, signature: bytes, label: bytes = b"swap0") -> io.BytesIO:
        data = bytearray(page * 4)
        struct.pack_into("<III", data, 1024, 1, 3, 0)
        data[1036:1052] = uuid.UUID("12345678-1234-5678-1234-567812345678").bytes
        data[1052:1052 + len(label)] = label
        data[page - 10:page - 10 + len(signature)] = signature
        return io.BytesIO(bytes(data))

    said = describe_swap(area(4096, b"SWAPSPACE2"))
    assert said == ("linux swap (4 KiB pages; 4 pages; UUID 12345678-1234-5678-1234-567812345678; label 'swap0')")
    assert "64 KiB pages" in describe_swap(area(65536, b"SWAPSPACE2"))            # an arm64 kernel's 64K pages
    hibernated = describe_swap(area(4096, b"S1SUSPEND"))
    assert "hibernated (swsusp): it holds the memory" in hibernated
    assert describe_swap(io.BytesIO(bytes(65536))) is None                          # zeros: not swap
    volume = SimpleNamespace(fs_type=None, fh=area(4096, b"SWAPSPACE2"), label="2")
    read = volmeta.read(volume)
    assert read["fields"]["content"].startswith("linux swap") and "no file system: a linux swap" in read["notes"][0]
