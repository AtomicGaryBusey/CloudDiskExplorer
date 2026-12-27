"""A damaged part of a disk image costs only what lies in it (cdexp/unread.py): the volumes elsewhere are listed and
read, the part is named with the reason, and nothing takes its place. The images are made here: a real FAT12 floppy
(tests/fixtures/floppy-1440.img.gz) as the partition of a 4 MiB disk, in each container with one table entry changed."""

import errno
import gzip
import io
import json
import lzma
import plistlib
import struct
import tarfile
import threading
import zipfile
import zlib
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import quote

import pytest

import vmdkwriter
from cdexp import aff4, cli, disk, diskcheck, ewf, gptcheck, qcow, udif, unread, vdi, vhdx, vmdk
from cdexp.blob import RemoteError
from cdexp.unread import Lost, Soft
from test_gptcheck import _gpt
from test_gui import env, server  # noqa: F401 (fixtures)
from test_secreview_containers import vhdx_image

MB = 1 << 20
FAT = gzip.decompress((Path(__file__).parent / "fixtures" / "floppy-1440.img.gz").read_bytes())
SAID = "not all of the disk could be read: 512 bytes at byte "


def _mbr(*entries) -> bytes:
    raw = bytearray(512)
    for slot, (kind, first, count) in enumerate(entries):
        struct.pack_into("<B3xB3xII", raw, 446 + 16 * slot, 0, kind, first, count)
    raw[510:] = b"\x55\xaa"
    return bytes(raw)


def _put(size: int, pieces: dict) -> bytes:
    data = bytearray(size)
    for at, raw in pieces.items():
        data[at:at + len(raw)] = raw
    return bytes(data)


PLAIN = _put(4 * MB, {0: _mbr((6, 2048, 4096)), MB: FAT, 3 * MB: b"\x33" * MB})


# -- each format, one entry of its tables changed ------------------------------------------------------------------

def _qcow2(bad=None) -> bytes:
    """64 KiB clusters; the entry of the cluster at `bad` points into the middle of a cluster."""
    c = 1 << 16
    table = [(3 + n) * c | 1 << 63 for n in range(64)]
    if bad is not None:
        table[bad // c] += 512
    return _put(3 * c, {0: struct.pack(">IIQIIQIIQQIIQ", 0x514649FB, 2, 0, 0, 16, 4 * MB, 0, 1, c, 0, 0, 0, 0),
                        c: struct.pack(">Q", 2 * c | 1 << 63), 2 * c: struct.pack(">64Q", *table)}) + PLAIN


def _vhdx(bad=None) -> bytes:
    """1 MiB blocks; the block at `bad` is in a state the format does not define."""
    states = {n: 4 + n << 20 | (4 if bad is not None and n == bad // MB else 6) for n in range(4)}
    return vhdx_image(size=4 * MB, bat=states, total=8 * MB, blocks={4 * MB: PLAIN})


def _vdi(bad=None) -> bytes:
    """1 MiB blocks; the block at `bad` is mapped past the end of the file."""
    blocks = [99 if bad is not None and n == bad // MB else n for n in range(4)]
    return _put(MB, {0x40: struct.pack("<III", vdi.SIGNATURE, 0x10001, 0x190) + struct.pack("<I", 1),
                     0x154: struct.pack("<II", 512, MB), 0x170: struct.pack("<QIIII", 4 * MB, MB, 0, 4, 4),
                     512: struct.pack("<4I", *blocks)}) + PLAIN


def _dmg(bad=None) -> bytes:
    """1 MiB zlib chunks; the one at `bad` is placed 7 bytes on, so it does not decompress."""
    stored, table = b"", bytearray(struct.pack(">4sIQQQ", b"mish", 1, 0, 8192, 0).ljust(0xC8, b"\0"))
    table += struct.pack(">I", 5)
    for n in range(4):
        raw = zlib.compress(PLAIN[n * MB:(n + 1) * MB])
        shift = 7 if bad is not None and n == bad // MB else 0
        table += struct.pack(">IIQQQQ", udif.ZLIB, 0, n * 2048, 2048, len(stored) + shift, len(raw))
        stored += raw
    table += struct.pack(">IIQQQQ", udif.END, 0, 8192, 0, len(stored), 0)
    plist = plistlib.dumps({"resource-fork": {"blkx": [{"Name": "x", "Data": bytes(table)}]}})
    return stored + plist + _put(512, {0: b"koly", 0x38: struct.pack(">II", 1, 1), 0x1EC: struct.pack(">Q", 8192),
                                       0xD8: struct.pack(">QQ", len(stored), len(plist))})


def _vmdk(bad=None) -> bytes:
    """A sparse extent of 64 KiB grains; the grain at `bad` is placed past the end of the file."""
    data = bytearray(vmdkwriter.monolithic_sparse(PLAIN))
    if bad is not None:
        directory, = struct.unpack_from("<Q", data, 56)
        table, = struct.unpack_from("<I", data, directory * 512)
        struct.pack_into("<I", data, table * 512 + bad // 65536 * 4, 1 << 24)
    return bytes(data)


def _ewf(bad=None) -> bytes:
    """An E01 of uncompressed 32 KiB chunks; one byte of the chunk at `bad` is changed."""
    def section(kind: bytes, body: bytes) -> bytes:
        at = len(out)
        head = kind.ljust(16, b"\0") + struct.pack("<QQ", at if kind == b"done" else at + 76 + len(body), 76 + len(body))
        head = head.ljust(72, b"\0")
        return head + struct.pack("<I", zlib.adler32(head)) + body

    chunk = 32768
    out = bytearray(b"EVF\x09\x0d\x0a\xff\x00" + struct.pack("<BHH", 1, 1, 0))
    volume = bytearray(1052)
    volume[0], volume[36] = 1, 1
    struct.pack_into("<IIIQ", volume, 4, len(PLAIN) // chunk, 64, 512, len(PLAIN) // 512)
    struct.pack_into("<I", volume, 1048, zlib.adler32(volume[:1048]))
    out += section(b"volume", bytes(volume))
    first, stored = len(out) + 76, bytearray()
    for at in range(0, len(PLAIN), chunk):
        stored += PLAIN[at:at + chunk] + struct.pack("<I", zlib.adler32(PLAIN[at:at + chunk]))
    if bad is not None:
        stored[bad // chunk * (chunk + 4) + 100] ^= 1
    out += section(b"sectors", bytes(stored))
    head = struct.pack("<IIQI", len(PLAIN) // chunk, 0, first, 0)
    entries = struct.pack(f"<{len(PLAIN) // chunk}I", *(n * (chunk + 4) for n in range(len(PLAIN) // chunk)))
    table = head + struct.pack("<I", zlib.adler32(head)) + entries + struct.pack("<I", zlib.adler32(entries))
    out += section(b"table", table)
    out += section(b"table2", table)
    out += section(b"done", b"")
    return bytes(out)


def _aff4(bad=None) -> bytes:
    """An image stream of stored 32 KiB chunks in bevies of 32; the index places the chunk at `bad` past its bevy."""
    chunk, per, stream = 32768, 32, "aff4://52000000-0000-4000-8000-000000000000"
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.comment = b"aff4://aec782d3-5f69-482b-9903-74c883a78fb0"
        z.writestr("version.txt", "major=1\nminor=0\ntool=cdexp's tests\n")
        z.writestr("container.description", z.comment)
        for bevy in range(len(PLAIN) // (chunk * per)):
            index = [(n * chunk + (1 << 30 if bad is not None and bad // chunk == bevy * per + n else 0), chunk)
                     for n in range(per)]
            name = f"{quote(stream, safe='')}/{bevy:08d}"
            z.writestr(name, PLAIN[bevy * per * chunk:(bevy + 1) * per * chunk])
            z.writestr(name + ".index", b"".join(struct.pack("<QI", *entry) for entry in index))
        z.writestr("information.turtle", f"""@prefix aff4: <http://aff4.org/Schema#> .
<{stream}> a aff4:ImageStream ; aff4:chunkSize {chunk} ; aff4:chunksInSegment {per} ;
    aff4:compressionMethod <http://aff4.org/Schema#compression/stored> ; aff4:size {len(PLAIN)} .
<aff4://70000000-0000-4000-8000-000000000000> a aff4:DiskImage, aff4:Image ;
    aff4:dataStream <{stream}> ; aff4:size {len(PLAIN)} .
""")
    return out.getvalue()


FORMATS = {"qcow2": (_qcow2, qcow.QcowReadError, "not at a whole cluster"),
           "vhdx": (_vhdx, vhdx.VhdxReadError, "payload state 4"),
           "vdi": (_vdi, vdi.VdiReadError, "lies past the end of the image"),
           "dmg": (_dmg, udif.UdifReadError, "does not decompress"),
           "vmdk": (_vmdk, vmdk.VmdkReadError, "past the end of the file"),
           "E01": (_ewf, ewf.EwfReadError, "fails its Adler-32 checksum"),
           "aff4": (_aff4, aff4.Aff4ReadError, "lies past bevy")}
UNIT = {"qcow2": 65536, "vmdk": 65536, "E01": 32768, "aff4": 32768}     # what one table entry places; 1 MiB in the others


@pytest.mark.parametrize("name", FORMATS)
def test_a_damaged_tail_hides_no_partition(name, tmp_path, env, capsys):  # noqa: F811
    """`cdexp info` ended at the error: the footer of a VHD is looked for in a disk's last sector."""
    make, error, reason = FORMATS[name]
    path = tmp_path / f"disk.{name}"
    path.write_bytes(make())
    cli.main(["info", str(path)])
    assert "[0]     2.0M fat" in (sound := capsys.readouterr().out) and "could" not in sound
    path.write_bytes(make(bad=4 * MB - 1))
    cli.main(["info", str(path)])
    listed = capsys.readouterr().out
    assert "[0]     2.0M fat" in listed and SAID + str(4 * MB - 512) in listed and reason in listed
    opened = cli.open_any(str(path))
    volume = disk.get_volume(opened, "0")
    assert volume.fs_type == "fat" and volume.fh.read(0) == b""
    volume.fh.seek(0)
    assert volume.fh.read(len(FAT)) == FAT                  # and every byte of the partition is still its own
    opened.seek(4 * MB - 512)
    with pytest.raises(error, match=reason):                # an error, never zeros
        opened.read(512)
    assert "missing" not in (cli.image_format(opened) or "") and disk.read_footer(opened) is None
    opened.close()


@pytest.mark.parametrize("name", FORMATS)
def test_a_damaged_volume_is_not_known_and_the_table_still_read(name, tmp_path):
    make, _, reason = FORMATS[name]
    path = tmp_path / f"disk.{name}"
    path.write_bytes(make(bad=MB))
    opened = cli.open_any(str(path))
    [volume] = disk.volumes(opened)
    opened.close()
    assert (volume.offset, volume.size, volume.fs_type) == (MB, 2 * MB, None)
    assert "what it holds is not known: " in volume.description and reason in volume.description


def test_a_volume_at_an_offset_says_what_could_not_be_read():
    data = _put(2 * MB, {0: FAT})
    [volume] = disk.volumes_at(Damaged(data, 0, 512), "at:0", detect=True)
    assert volume.fs_type is None and "what it holds is not known: 512 bytes at byte 0 (a damaged cluster)" in \
        volume.description
    with pytest.raises(KeyError, match="recognized filesystem; volume 0: what it holds is not known"):
        disk.get_volume(Damaged(data, 0, 512), "auto")


def test_the_gui_lists_a_disk_with_a_damaged_tail(server, tmp_path):  # noqa: F811
    path = tmp_path / "disk.qcow2"
    path.write_bytes(_qcow2(bad=4 * MB - 1))
    server.json("POST", "/api/disks", {"name": "cut", "url": str(path)}, expect=201)
    [volume] = server.json("GET", "/api/disks/cut")["volumes"]
    assert volume["fs_type"] == "fat" and SAID in volume["description"]


# -- a damaged range slid over disks -------------------------------------------------------------------------------

class Damaged(io.BytesIO):
    """A disk whose bytes [start, end) raise `error` when read."""
    allocated = cache_path = None
    once = False            # whether the next read of the place is answered

    def __init__(self, data, start=0, end=0, error=None):
        super().__init__(data)
        self.size, self.start, self.end = len(data), start, end
        self.error = error or qcow.QcowReadError("a damaged cluster")

    def read(self, n=-1):
        at, data = self.tell(), super().read(n)
        if data and at < self.end and at + len(data) > self.start:
            self.seek(at)
            if self.once:
                self.start = self.end = 0
            raise self.error
        return data


def _gpt_disk() -> bytes:
    data = _gpt(sectors=8192, parts=((0, 2048, 6143, "one"),))
    data[MB:MB + len(FAT)] = FAT
    return bytes(data)


def _zip_tail() -> bytes:
    import zipfile

    held = io.BytesIO()
    with zipfile.ZipFile(held, "w") as z:
        z.writestr("a.txt", "a" * 3000)
    return _put(2 * MB, {0: FAT, 2 * MB - len(held.getvalue()): held.getvalue()})


DISKS = {"mbr": lambda: _put(8 * MB, {0: _mbr((6, 2048, 4096), (5, 6144, 10240)), MB: FAT, 3 * MB: _mbr((6, 2048, 4096)),
                                      4 * MB: FAT}),
         "gpt": _gpt_disk, "fat": lambda: FAT + bytes(MB), "zip tail": _zip_tail}


def _row(volume) -> tuple:
    return volume.offset, volume.size, volume.fs_type


def _places(size: int, volumes: list) -> list:
    edges = {0, size} | {v.offset for v in volumes} | {v.offset + v.size for v in volumes}
    found = {(edge + step, length) for edge in edges for length in (512, 65536)
             for step in (-65536, -33 * 512, -4096, -1024, -512, 0, 512, 1024, 4096, 65536)}
    return sorted({(max(0, at), min(size, at + length)) for at, length in found if at < size and at + length > 0})


@pytest.mark.parametrize("name", DISKS)
def test_one_damaged_range_costs_only_what_lies_in_it(name):
    data = DISKS[name]()
    sound = {_row(v) for v in disk.volumes(Damaged(data))}
    assert all(kind for _, _, kind in sound) and "could" not in disk.volumes(Damaged(data))[0].description
    for start, end in _places(len(data), disk.volumes(Damaged(data), detect=False)):
        found = disk.volumes(Damaged(data, start, end))
        said = " ".join(v.description for v in found)
        for volume in found:            # nothing made up: what the sound disk has, or a volume that says it is unsure
            assert _row(volume) in sound or "could not" in volume.description, (start, end, volume.description)
        missing = sound - {_row(v) for v in found}
        if missing:
            assert f"at byte {start - start % 512}" in said or "a damaged cluster" in said, (start, end, said)
        table = start < 34 * 512 or (name == "mbr" and start < 3 * MB + 512 and end > 3 * MB)
        for offset, size, _ in missing:     # a volume is lost only with its own bytes, or the table that places it
            assert (start < offset + size and end > offset) or table, (start, end, offset, said)
        if name == "gpt":                   # and there the other copy of the table places it
            assert [(v.offset, v.size) for v in found] == [(MB, 2 * MB)], (start, end, said)


@pytest.mark.parametrize("name", DISKS)
@pytest.mark.parametrize("place", ["start", "end"])
def test_a_source_that_does_not_answer_is_not_damage(name, place):
    data = DISKS[name]()
    start = 0 if place == "start" else len(data) - 512
    with pytest.raises(RemoteError):
        disk.volumes(Damaged(data, start, start + 512, RemoteError("timed out")))


def test_a_link_that_does_not_answer_ends_the_listing_too():
    """An extended boot record: the partitions before it were listed as if the chain ended there."""
    with pytest.raises(RemoteError):
        disk.volumes(Damaged(DISKS["mbr"](), 3 * MB, 3 * MB + 512, RemoteError("timed out")))


def test_an_answer_that_comes_late_is_not_taken_for_a_damaged_table():
    """The backup GPT's entries, asked for once in vain: the damaged primary was then read in its place."""
    data = bytearray(_gpt_disk())
    data[1024 + 60] ^= 1
    image = Damaged(bytes(data), len(data) - 33 * 512, len(data) - 32 * 512, RemoteError("timed out"))
    image.once = True
    with pytest.raises(RemoteError):
        disk.volumes(image)
    [volume] = disk.volumes(image)
    assert "read from the backup GPT" in volume.description


FIXTURES = Path(__file__).parent / "fixtures"


def _ldm() -> bytes:
    with tarfile.open(FIXTURES / "ldm" / "ldm-data.tar.xz") as tar:
        return tar.extractfile(next(m for m in tar if m.name.endswith("2008r2-mirrored-2.img"))).read()


# One of several places that say what a volume is: (image, the byte damaged, a volume still listed, what it must say)
ONE_OF_SEVERAL = {
    "a mirror's superblock, looked for in four places": (lambda: gzip.decompress(
        (FIXTURES / "md" / "fs-raid1-0.img.gz").read_bytes()), 14614528, ("0:md", "ext"), "RAID1 array"),
    "the last of ZFS's four labels": (lambda: lzma.decompress((FIXTURES / "zfs" / "tank1.img.xz").read_bytes()),
                                      258997760, ("0:zfs54", "zfs"), "ZFS dataset"),
    "a Btrfs volume's first sector, which it does not use": (lambda: gzip.decompress(
        (FIXTURES / "btrfs-plain.img.gz").read_bytes()), 0, ("0", "btrfs"), "not all of it could be read: 512 bytes"),
    "an optical image's first descriptor": (lambda: gzip.decompress(
        (FIXTURES / "optical-xorriso.iso.gz").read_bytes()), 32768, ("0", "iso9660"), "Joliet tree"),
    "a dynamic disk's private header": (_ldm, 1065472, ("2", None), "512 bytes at byte 1065472 (a damaged"),
    "a GPT's first header": (_gpt_disk, 512, ("0", "fat"), "the primary GPT is damaged (LBA 1 could not be read)"),
}


@pytest.mark.parametrize("name", ONE_OF_SEVERAL)
def test_a_place_that_cannot_be_read_is_no_answer_about_the_others(name):
    make, at, (label, kind), said = ONE_OF_SEVERAL[name]
    volume = next(v for v in disk.volumes(Damaged(make(), at, at + 512)) if v.label == label)
    assert volume.fs_type == kind and said in volume.description, volume.description


# -- a set of files with a part missing, and the readers beside the listing ----------------------------------------

@pytest.mark.parametrize("here", [1, 2, 3, 4])
def test_a_split_set_that_lacks_its_last_parts_is_said_to_where_a_partition_goes_on(here, tmp_path, env, capsys):  # noqa: F811
    """Nothing said that parts can be missing: only that the volume runs past the disk's end."""
    for n in range(here):
        (tmp_path / f"disk.img.{n + 1:03d}").write_bytes(PLAIN[n * MB:(n + 1) * MB])
    first = str(tmp_path / "disk.img.001")
    said = (f"INCOMPLETE, most likely: volume 0 goes on past the last part that is here, so disk.img.{here + 1:03d} and "
            "those after it can be missing")
    for command in ("info", "check-disk"):
        cli.main([command, first])
        out = " ".join(capsys.readouterr().out.split())
        assert (said in out) == (here < 3), (command, out)
    (tmp_path / "whole.img").write_bytes(PLAIN[:2 * MB])                # not a set: no part's name to give
    cli.main(["info", str(tmp_path / "whole.img")])
    assert "INCOMPLETE" not in capsys.readouterr().out


@pytest.mark.parametrize("gone", [2, 3, 4])
def test_a_split_set_is_read_to_its_missing_part(gone, tmp_path, env, capsys):  # noqa: F811
    """The disk ends where the missing part starts: said, where a later part shows that there is more, and the volumes
    before it are listed and read."""
    for n in range(4):
        if n + 1 != gone:
            (tmp_path / f"disk.img.{n + 1:03d}").write_bytes(PLAIN[n * MB:(n + 1) * MB])
    first = str(tmp_path / "disk.img.001")
    cli.main(["info", first])
    out = capsys.readouterr().out
    assert ("INCOMPLETE: part disk.img.003 is missing and disk.img.004 is here" in out) == (gone == 3)
    assert f"size:     {(gone - 1) * MB} " in out and ("INCOMPLETE" in out) == (gone < 4)
    opened = cli.open_any(first)
    [volume] = disk.volumes(opened)
    assert "most likely" not in out         # a later part shows it, or the partition ends in what is here
    assert (volume.offset, volume.size, volume.fs_type) == (MB, 2 * MB, None if gone == 2 else "fat")
    assert ("starts past the end of the disk" in volume.description) == (gone == 2)
    assert ("which holds 1048576 of its 2097152 bytes" in volume.description) == (gone == 3)
    volume.fh.seek(0)
    assert volume.fh.read(2 * MB) == PLAIN[MB:min((gone - 1) * MB, 3 * MB)]         # what is there, and no zeros after it
    cli.main(["check-disk", first, "--json"])
    report = json.loads(capsys.readouterr().out)
    assert ("INCOMPLETE" in report.get("incomplete", "")) == (gone < 4)
    opened.close()


def test_a_parallels_cluster_past_the_end_costs_only_what_lies_in_it(tmp_path):
    from test_parallels import G, ZERO, _descriptor, _expanding, _write

    for bad in (None, 2, 7):                    # clusters of 512 KiB: in the volume, at the disk's end
        image = bytearray(_expanding(8192, {n: PLAIN[n * MB // 2:(n + 1) * MB // 2] for n in range(8)}, cluster=1024))
        if bad is not None:
            struct.pack_into("<I", image, 64 + 4 * bad, 1 << 24)
        folder = _write(tmp_path / f"{bad}.hdd", _descriptor(8192, [(0, 8192, [(G[0], "Compressed", "t.hds")])],
                                                             [(G[0], ZERO)]), {"t.hds": bytes(image)})
        opened = cli.open_any(str(folder))
        [volume] = disk.volumes(opened)
        assert (volume.offset, volume.fs_type) == (MB, None if bad == 2 else "fat")
        assert ("is past the end of the file" in volume.description) == (bad is not None)
        rows = _check(opened)[0]["regions"]
        assert [(r["offset"], r["length"]) for r in rows if r["what"].startswith("not readable: ")] == \
            ([(7 * MB // 2, MB // 2)] if bad == 7 else [])
        opened.close()


def test_the_table_says_which_of_its_sectors_could_not_be_read():
    from cdexp import parttable

    mbr = DISKS["mbr"]()
    assert parttable.read(Damaged(mbr))["notes"] == []
    whole = parttable.read(Damaged(mbr))["entries"]
    cut = parttable.read(Damaged(mbr, 3 * MB, 3 * MB + 512))
    assert cut["entries"] == [e for e in whole if e["in"] == "MBR"] and \
        "EBR at sector 6144 not read whole: what its chain lists from there is not known" in " ".join(cut["notes"])
    none = parttable.read(Damaged(mbr, 0, 512))
    assert none["entries"] == [] and none["notes"] == [
        "sector 0 could not be read: whether it holds a partition table is not known"]
    gpt = _gpt_disk()
    found = parttable.read(Damaged(gpt, 0, 512))
    assert found["entries"] and found["entries"] == parttable.read(Damaged(gpt))["entries"]
    assert found["notes"][0].startswith("sector 0 could not be read; a GPT header is at byte 512")


def test_a_slices_label_that_cannot_be_read_is_not_said_to_be_missing():
    data = _put(4 * MB, {0: _mbr((0xA5, 2048, 4096))})
    for bad, said in ((None, "no BSD disklabel in its second sector"),
                      (MB + 512, "its second sector, where a BSD disklabel is, could not be read")):
        image = Damaged(data) if bad is None else Damaged(data, bad, bad + 512)
        assert said in " ".join(v.description for v in disk.volumes(image, detect=False)), bad


def test_4096_byte_sectors_are_not_advised_by_a_place_that_cannot_be_read():
    """An MBR counts in sectors and says not of what size: with a file system at eight times an entry's place and none
    at the place itself, 4096 is advised. A place that cannot be read is not one with nothing there."""
    data = _put(4 * MB, {0: _mbr((6, 256, 512)), 8 * 256 * 512: FAT[:512]})
    [sound] = disk.volumes(Damaged(data), detect=False)
    [bad] = disk.volumes(Damaged(data, 256 * 512, 257 * 512), detect=False)
    assert f"try at:{MB}" in sound.description and "try at:" not in bad.description


def test_a_member_of_a_pool_is_asked_for_without_ending_the_listing():
    from cdexp import spaces

    data = b"SPACEDB ".ljust(MB, b"\0")
    assert spaces.is_member(Damaged(data)) and not spaces.is_member(damaged := Damaged(data, 0, 512))
    assert unread.lost_of(damaged).places == [(0, 512, "a damaged cluster")]


# -- check-disk ----------------------------------------------------------------------------------------------------

def _check(source) -> tuple[dict, str, list]:
    from cdexp import ops

    result = ops.run_check_disk(source, SimpleNamespace(extract=None, extract_all=False), lambda _: None)
    return json.loads("".join(result.render("json"))), \
        "".join(result.render("txt")), result.notes


@pytest.mark.parametrize("name", FORMATS)
def test_check_disk_reads_what_is_not_damaged(name, tmp_path, env, capsys):  # noqa: F811
    """`cdexp check-disk` ended at the error of the first damaged cluster."""
    make, _, reason = FORMATS[name]
    path = tmp_path / f"disk.{name}"
    path.write_bytes(make(4 * MB - 1))
    cli.main(["check-disk", str(path), "--json"])
    report = json.loads(capsys.readouterr().out)
    [row] = [r for r in report["regions"] if r["what"].startswith("not readable: ")]
    size = UNIT.get(name, MB)
    assert (row["offset"], row["length"], row["nonzero"], row["finding"]) == (4 * MB - size, size, None, True)
    assert reason in row["what"] and "MBR" in [r["what"] for r in report["regions"]]
    assert report["not readable"].startswith(f"1 region(s), {size} bytes") and report["unexplained"].startswith("1 " if name in UNIT else "0 ")
    assert report["written outside partitions"] == sum(
        r["length"] for r in report["regions"] if r is not row and r["what"] != "written, all zeros")
    left = report["unpartitioned bytes"] - report["written outside partitions"] - size
    assert report["outside partitions, the rest"].startswith(f"{left} bytes read as zeros")
    cli.main(["check-disk", str(path)])
    said = capsys.readouterr()
    assert f"! {4 * MB - size:>16} +{size}" in said.out and "not readable: 1 region(s)" in said.out


def _planted() -> bytes:
    """The MBR disk with things written outside its partitions: a boot loader of 9 sectors, noise, a fill, a list."""
    data = bytearray(DISKS["mbr"]())
    core = bytearray(b"\x52" * 512)
    core[500:512] = struct.pack("<QHH", 2, 8, 0x820)
    data[512:1024] = core
    data[1024:1024 + 8 * 512] = bytes(n % 251 + 1 for n in range(8 * 512))
    data[64 * 512:80 * 512] = bytes(n * 7 % 253 + 1 for n in range(16 * 512))
    data[100 * 512:110 * 512] = b"\xcc\x33" * 2560
    return bytes(data)


def _sectors(rows: list) -> dict:
    return {at: r["what"] for r in rows for at in range(r["offset"], r["offset"] + r["length"], 512)
            if r["what"] != "written, all zeros"}


def test_check_disk_loses_only_the_damaged_sectors_wherever_they_are():
    data = _planted()
    sound, _, _ = _check(Damaged(data))
    want, outside = _sectors(sound["regions"]), sound["unpartitioned bytes"]
    assert "GRUB" in want[1024] and "unexplained" == want[64 * 512] and "short byte pattern" in want[100 * 512]
    for start in (512, 1024, 3 * 512, 60 * 512, 64 * 512, 70 * 512, 79 * 512, 105 * 512, 200 * 512):
        for length in (1, 512, 5 * 512):
            lost = range(start, start + length, 512)
            report, text, notes = _check(Damaged(data, start, start + length))
            got = _sectors(report["regions"])
            assert all(got[at] == "not readable: a damaged cluster" for at in lost), (start, length)
            # with the boot loader's first sector its list of sectors is gone: the rest is data nothing explains
            assert {at: what for at, what in got.items() if at not in lost} == \
                {at: "unexplained" if start == 512 and "GRUB" in what else what for at, what in want.items()
                 if at not in lost}, (start, length)
            size = 512 * len(lost)
            rest = report["outside partitions, the rest"].split()[0]
            assert int(rest) + size + report["written outside partitions"] == outside == report["unpartitioned bytes"]
            assert f"{size} bytes outside partitions" in text and any(f"{size} bytes" in note for note in notes)


def test_check_disk_says_a_first_sector_that_cannot_be_read():
    data = _planted()
    first = disk.volumes(Damaged(data), detect=False)[0].offset
    report, text, _ = _check(Damaged(data, first, first + 512))
    assert report["not readable in a volume"] == f"512 bytes at byte {first} (a damaged cluster)" and \
        "not readable in a volume: 512 bytes" in text and "not readable" not in report
    report, _, notes = _check(Damaged(data, 0, 512))
    assert "512 bytes at byte 0" in json.dumps(report) and any("could not" in n for n in notes)


def test_a_large_missing_part_is_not_asked_for_sector_by_sector():
    data = bytes(b"\x01" * (40 * MB))
    image = Damaged(data, 5 * MB + 512, 30 * MB - 512)
    reads = []
    image.read = lambda n=-1: reads.append(n) or Damaged.read(image, n)
    runs = [(start, end, bool(why)) for start, end, _, why in diskcheck._pieces(image, 0, len(data))]
    assert sum(end - start for start, end, _ in runs) == len(data) and len(reads) < 3 * 2048 + 200
    assert [r for r in runs if r[2]][0][0] == 5 * MB + 512 and [r for r in runs if r[2]][-1][1] == 30 * MB - 512
    assert all(a[1] == b[0] for a, b in zip(runs, runs[1:]))


def test_check_disk_scans_where_the_allocation_tables_are_damaged():
    class Torn(Damaged):
        def allocated_ranges(self):
            raise qcow.QcowReadError("a damaged table")

    data = _planted()
    report, _, _ = _check(Torn(data))
    assert _sectors(report["regions"]) == _sectors(_check(Damaged(data))[0]["regions"])
    assert "not whole: a damaged table" in report["written ranges from"]
    Torn.allocated_ranges = lambda self: (_ for _ in ()).throw(RemoteError("timed out"))
    with pytest.raises(RemoteError):
        _check(Torn(data))


def test_check_disk_ends_at_a_source_that_does_not_answer():
    with pytest.raises(RemoteError):
        _check(Damaged(_planted(), 64 * 512, 65 * 512, RemoteError("timed out")))


# -- a source that does not answer --------------------------------------------------------------------------------

class Unanswered(io.BytesIO):
    """A disk whose read number `fail` gets no answer, as a link that ran out does; every other is answered."""
    allocated = cache_path = None

    def __init__(self, data, fail=None, error=None):
        super().__init__(data)
        self.size, self.fail, self.reads = len(data), fail, 0
        self.error = error or RemoteError("timed out")

    def read(self, n=-1):
        self.reads += 1
        if self.reads == self.fail:
            raise self.error
        return super().read(n)


def _fixture(name: str) -> bytes:
    data = (FIXTURES / name).read_bytes()
    return lzma.decompress(data) if name.endswith(".xz") else gzip.decompress(data)


OPENED = {"reiserfs": "reiserfs-3.6.img.gz", "erofs": "erofs-lz4hc.img.gz", "f2fs": "f2fs-default.img.gz",
          "squashfs": "squashfs-zstd.img.gz", "cramfs": "cramfs.img.xz", "jffs2": "jffs2-deleted.img.xz",
          "btrfs": "btrfs-plain.img.gz", "vmfs": "vmfs6.bin.gz", "ufs": "ufs2.img.gz", "qnx": "qnx6-le.bin.gz",
          "udf": "optical-udf.img.gz", "refs": "refs-2022.vhd.xz", "xfs": "prealloc-xfs.img.gz",
          "ext": "linux-ext4.img.gz", "ntfs": "ntfs-meta.img.gz", "lvm": "lvm.bin.gz", "md": "md/fs-raid1-0.img.gz"}


def _said(vols) -> list:
    return [(*_row(v), v.description) for v in vols]


@pytest.mark.parametrize("name", OPENED)
def test_a_read_that_gets_no_answer_leaves_the_listing_whichever_it_is(name):
    """EROFS's own superblock read, say, asked for once in vain: "recognised by its superblock but not read: no EROFS
    superblock", of a sound volume. Python chains what is being handled to every later error too, so the second try is
    made in the handler of the first as well as after it."""
    data = _fixture(OPENED[name])
    sound = Unanswered(data)
    want = _said(disk.volumes(sound))
    assert sound.reads > 20 or name == "lvm"
    for fail in sorted({1 + n * (sound.reads - 1) // 23 for n in range(24)}):
        source = Unanswered(data, fail)
        try:
            pytest.fail(f"read {fail} of {sound.reads}: {_said(disk.volumes(source))}")
        except RemoteError:
            assert _said(disk.volumes(source)) == want, fail
        assert _said(disk.volumes(source)) == want


@pytest.mark.parametrize("name", [name for name in OPENED if name not in ("lvm", "md", "refs")])
def test_nothing_is_said_of_a_volume_whose_source_did_not_answer(name):
    data = _fixture(OPENED[name])
    sound = Unanswered(data)
    want = disk.detect_filesystem(disk.SubFile(sound, 0, len(data)))[0]
    assert want == name
    for fail in range(max(1, sound.reads - 12), sound.reads + 1):       # those that open it, after it was recognised
        volume = disk.SubFile(Unanswered(data, fail), 0, len(data))
        with pytest.raises(RemoteError):
            disk.detect_filesystem(volume)
        assert not getattr(volume, "cdexp_unreadable", None) and not getattr(volume, "cdexp_note", None)
        assert disk.detect_filesystem(volume)[0] == want and not getattr(volume, "cdexp_unreadable", None)


class UnansweredFile(io.FileIO):
    """The same of a file, for the images too large to hold."""
    allocated = cache_path = None

    def __init__(self, path, fail=None):
        super().__init__(path, "rb")
        self.size, self.fail, self.reads = Path(path).stat().st_size, fail, 0

    def read(self, n=-1):
        self.reads += 1
        if self.reads == self.fail:
            raise RemoteError("timed out")
        return super().read(n)


@pytest.fixture(scope="module")
def sets(tmp_path_factory):
    """Each kind of set: how it is opened, and its member files."""
    from cdexp import ldm, lvmvg, mdraid, spaces
    from cdexp.zfs.volume import open_pool
    from test_spaces import build_pool

    folder = tmp_path_factory.mktemp("sets")

    def files(*names):
        for name in names:
            (folder / Path(name).name).write_bytes(_fixture(name))
        return [folder / Path(name).name for name in names]

    with tarfile.open(FIXTURES / "ldm" / "ldm-data.tar.xz") as tar:
        members = [m for m in tar if m.name.startswith("ldm-2008r2-raid5-")]
        tar.extractall(folder, members, filter="data")
    (folder / "pool").mkdir()
    return {"vg": (lvmvg.open_vg, files("lvm-mirror-1.bin.gz", "lvm-mirror-2.bin.gz")),
            "md": (mdraid.open_array, files("md/fs-raid1-0.img.gz", "md/fs-raid1-1.img.gz")),
            "ldm": (ldm.open_volume, [folder / m.name for m in members]),
            "zpool": (open_pool, files("zfs/tank10-sdc.img.xz")),
            "spaces": (spaces.open_space, list(build_pool(folder / "pool")[0].values()))}


@pytest.mark.parametrize("kind", ["vg", "md", "ldm", "zpool", "spaces"])
def test_a_set_is_not_said_to_lack_a_member_that_did_not_answer(sets, kind):
    open_set, paths = sets[kind]

    def attempt(fail) -> int:
        opened = {str(path): UnansweredFile(path, fail if path == paths[-1] else None) for path in paths}
        try:
            open_set(f"{kind}:{'+'.join(opened)}", str, lambda name, cache_dir=None: opened[name])
        except RemoteError:
            raise
        except Exception as exc:                # a set that asks which volume to open has read its members
            assert "choose" in str(exc) or "#" in str(exc), exc
        finally:
            for member in opened.values():
                member.close()
        return opened[str(paths[-1])].reads

    reads = attempt(None)
    for fail in sorted({1 + n * (reads - 1) // 39 for n in range(40)}):
        with pytest.raises(RemoteError):
            attempt(fail)


def test_a_space_of_one_column_is_not_called_unchecked_by_a_read_that_got_no_answer(tmp_path):
    """Its layout is taken as recorded, and said to be unchecked when no volume is found in it: a read that failed
    while one was looked for was taken for none."""
    from cdexp import spaces
    from test_spaces import UNIT, _metadata

    data = bytearray(_gpt(sectors=8192, parts=((0, 2048, 6143, "one"),)))       # a BitLocker volume in it, by its marks
    data[MB + 3:MB + 11] = b"-FVE-FS-"
    struct.pack_into("<3Q", data, MB + 0xB0, 65536, 2 * 65536, 3 * 65536)
    for n in range(1, 4):
        data[MB + n * 65536:MB + n * 65536 + 64] = b"-FVE-FS-".ljust(16, b"\0") + b"\x07" * 48
    guid, slab = b"\x11" * 16, 1 + spaces.DATA_START_UNITS
    path = tmp_path / "member.bin"
    with open(path, "wb") as out:
        out.write(_metadata(guid, {1: guid}, "One", UNIT, UNIT, [(0, 0, 1, 1)]))
        out.seek(slab * UNIT)
        out.write(data)
        out.truncate((slab + 1) * UNIT)

    def attempt(fail):
        member = UnansweredFile(path, fail)
        try:
            space = spaces.open_space(f"spaces:{path}#One", str, lambda name, cache_dir=None: member)
            assert space.interleave_verified and space.columns == 1
            return member.reads
        finally:
            member.close()

    reads = attempt(None)
    for fail in range(max(1, reads - 20), reads + 1):
        with pytest.raises(RemoteError):
            attempt(fail)


def test_a_member_or_a_key_is_not_judged_by_a_read_that_got_no_answer():
    """Each took the failed read for its answer: not a physical volume, a database not read, no shadow copies, not
    encrypted, a key that does not fit."""
    from cdexp import ldm, lvmvg

    pv, dynamic, luks = _fixture("lvm.bin.gz"), _ldm(), _put(MB, {0: b"LUKS\xba\xbe\0\1"})
    small = _fixture("floppy-1440.img.gz")

    def locked(fh):
        disk.unlock(disk.Volume("0", 0, fh.size, "", fh, encryption="luks"), {"passphrase": "x"})

    def detached(fh):
        return disk.encryption_of(disk.Volume("1", 0, 3 << 30, "", disk.SubFile(io.BytesIO(bytes(MB)), 0, MB)),
                                  [disk.Volume("0", 0, fh.size, "", fh)])

    for data, ask in ((pv, lvmvg.is_pv), (dynamic, ldm.describe_member), (small, disk.shadow_copies), (small, detached)):
        sound = Unanswered(data)
        ask(disk.SubFile(sound, 0, len(data)))
        assert sound.reads
        for fail in range(1, min(sound.reads, 40) + 1):
            with pytest.raises(RemoteError):
                ask(disk.SubFile(Unanswered(data, fail), 0, len(data)))
    with pytest.raises(RemoteError):
        locked(disk.SubFile(Unanswered(luks, 1), 0, len(luks)))
    with pytest.raises(disk.UnlockError):
        locked(disk.SubFile(Unanswered(luks), 0, len(luks)))


def test_a_short_answer_from_the_source_is_not_damage():
    """The three had only a text, as a container's read error has."""
    from cdexp.blob import RemoteDisk

    short = SimpleNamespace(page=512, size=4096, max_run=8, reuse=True, readahead_pages=1, pages=8, store=None,
                            _memory={}, _memory_lock=threading.Lock(), _page_length=lambda page: 512,
                            _is_unwritten=lambda page: False, has_page=lambda page: True, _ensure=lambda pages: None,
                            _request=lambda method, span: SimpleNamespace(content=b"short"))
    for ask, said in ((lambda: RemoteDisk._fetch_run(short, 0, 2), "short read at 0: 5 of 1024 bytes"),
                      (lambda: RemoteDisk._ask(short, 512, 100), "short read at 512: 5 of 100 bytes"),
                      (lambda: RemoteDisk.get_page(short, 3), "page 3 could not be read")):
        with pytest.raises(RemoteError, match=said):
            ask()


def test_what_counts_as_no_answer():
    from cdexp.parts import ProbeFailed

    for gone in (RemoteError("x"), ProbeFailed("x"), TimeoutError(), ConnectionResetError(),
                 OSError(errno.ESTALE, "Stale file handle"), OSError(errno.ENODEV, "No such device")):
        assert unread.unanswered(gone) is gone and unread.damage(gone) is None
        with pytest.raises(type(gone)):
            Soft(Damaged(bytes(512))).note(gone)
    for other in (qcow.QcowReadError("bad"), OSError(errno.EIO, "Input/output error"), ValueError("x"),
                  FileNotFoundError(errno.ENOENT, "no such tool")):
        assert unread.unanswered(other) is None


# -- the view detectors read through -------------------------------------------------------------------------------

def test_a_read_gives_the_bytes_before_the_damage_and_never_zeros():
    data = bytes(n * 7 % 255 + 1 for n in range(8192))
    for start in range(0, 8192, 512):
        view = Soft(Damaged(data, start, start + 512), Lost())
        view.seek(100)
        assert view.read(8000) == data[100:max(100, start)] and view.tell() == max(100, start)
        assert view.lost.places == [(start, start + 512, "a damaged cluster")]
        assert view.missed(start, 1) and not view.missed(start - 512, 512) and not view.missed(start + 512, 512)
        at, tail = view.end(8000)
        assert (at, tail) == ((start + 512, data[start + 512:]) if start + 512 > 192 else (192, data[192:]))


def test_what_counts_as_damage():
    def made(cause, error=ValueError):
        try:
            try:
                raise cause
            except type(cause):
                raise error("made of it")
        except error as exc:
            return exc

    bad = qcow.QcowReadError("bad")
    assert unread.damage(bad) is bad and unread.damage(made(bad)) is bad
    assert unread.damage(OSError(5, "Input/output error")) is not None
    for other in (RemoteError("no answer"), TimeoutError(), ConnectionResetError(), OSError(116, "Stale file handle"),
                  OSError(22, "negative seek position"), ValueError("not a table"), KeyError("x")):
        assert unread.damage(other) is None and unread.damage(made(other)) is None
    assert unread.damage(made(RemoteError("no answer"), qcow.QcowReadError)) is None
    with pytest.raises(KeyboardInterrupt):
        Soft(Damaged(bytes(512), 0, 512, KeyboardInterrupt())).read(512)


def test_places_are_joined_capped_and_said_once():
    lost = Lost()
    for n in (3, 1, 2):
        lost.add(n * 512, 512, OSError("bad"))
    assert lost.said() == "1536 bytes at byte 512 (bad)" and lost.said("x " + lost.said()) == ""
    for n in range(100):
        lost.add(n * 4096 + 65536, 1, OSError("bad"))
    assert len(lost.places) == unread.MAX_PLACES and lost.said().endswith("; and 85 more")


def test_a_backup_gpt_that_cannot_be_read_is_not_said_to_be_missing():
    data = bytearray(_gpt_disk())
    data[1024 + 60] ^= 1                                    # the primary's entries fail their checksum
    found = gptcheck.check(Damaged(bytes(data), len(data) - 512, len(data)))
    assert found.backup is None and found.primary.problems
    [volume] = disk.volumes(Damaged(bytes(data), len(data) - 512, len(data)))
    assert volume.offset == MB and SAID + str(len(data) - 512) in volume.description


# -- an archive without its end, and one whose end cannot be read ---------------------------------------------------

def _zip() -> bytes:
    import zipfile

    held = io.BytesIO()
    with zipfile.ZipFile(held, "w") as z:
        for name in ("a.txt", "b.txt"):
            z.writestr(name, name * 1000)
    return held.getvalue()


def test_a_zip_whose_end_cannot_be_read_is_not_said_to_be_cut_short():
    """A whole ZIP: its end is there, behind a damaged sector. One cut short says so."""
    data = _zip()
    cut = disk.volumes(Damaged(data[:-60]))[0]
    cut.fs.members()
    assert "the end of the archive is missing" in cut.fs.problems[0]
    (vol,) = disk.volumes(Damaged(data, len(data) - 100, len(data)))
    assert vol.fs is None and "a damaged cluster" in vol.fh.cdexp_unreadable


def test_a_zips_end_that_got_no_answer_is_not_missing():
    """Asked again it would be there: the archive was listed from its local headers as one cut short."""
    from cdexp.archive import open_archive

    data = _zip()
    image = Damaged(data, len(data) - 30, len(data), RemoteError("timed out"))
    image.once = True
    with pytest.raises(RemoteError):
        open_archive(image, "zip")
    assert [m.stored for m in open_archive(image, "zip").members()] == ["a.txt", "b.txt"]


def test_a_damaged_part_hides_no_zip_that_starts_the_disk():
    """What cannot be read of a disk that starts as a ZIP is no volume there (nor is it a ZIP's end that is missing)."""
    data = _zip() + bytes(2 * MB)
    for at in (1024, 0x8000, 0x10000, len(data) - 512):
        (vol,) = disk.volumes(Damaged(data, at, at + 512), detect=False)
        assert vol.tree == "archive:zip", (at, vol.description)
