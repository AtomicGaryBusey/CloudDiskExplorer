"""An NTFS volume whose boot sector is damaged opens by the copy at its end, unless something else is there; and the
checks that read $MFT themselves, on one with a sector that cannot be read."""

import gzip
import struct
from types import SimpleNamespace

import pytest

from cdexp import allocation, disk as disk_module, extendcheck, history, mftmirror, volcheck
from cdexp.blob import RemoteError
from cdexp.disk import SubFile, Volume, detect_filesystem, volumes
from test_gui import env, server  # noqa: F401 (fixtures)
from test_ntfs_damage import FIXTURES, MFT, OPEN, BadDisk, _built, _image, _paths, closed  # noqa: F401


def _with_copy(name="ntfs-meta") -> bytearray:
    data = bytearray(_image(name))
    total, = struct.unpack_from("<Q", data, 0x28)
    return data[:total * 512].ljust(total * 512, b"\0") + data[:512]


def _damage(data: bytearray, how: str) -> BadDisk:
    if how == "zeros":
        data[:512] = bytes(512)
    elif how == "random":
        data[:512] = bytes((i * 7 + 3) % 251 for i in range(512))
    return BadDisk(bytes(data), range(0, 512) if how == "unreadable" else range(0))


@pytest.mark.parametrize("how, word", [("unreadable", "cannot be read"), ("zeros", "is all zeros"),
                                       ("random", "holds something else")])
def test_a_volume_opens_by_the_copy_of_its_boot_sector(tmp_path, how, word):
    whole = set(_paths(_built(BadDisk(bytes(_with_copy())), tmp_path)[1]))
    disk = _damage(_with_copy(), how)
    vol, = volumes(disk)                                        # a whole disk with no table
    at = disk.size - 512
    assert vol.fs_type == "ntfs" and f"sector 0 {word}: opened by the copy" in vol.description
    assert f"at byte {at}, the last sector of the volume" in vol.description and "formatted again" in vol.description
    assert vol.trouble == vol.fh.cdexp_note and vol.description.count("formatted again") == 1
    volume, idx, said = _built(disk, tmp_path)
    assert set(_paths(idx)) == whole and f"warning: sector 0 {word}" in said
    # kept with the index, so that a later ls or find says there is a problem noted; said once while it was built
    assert idx.problems()[0] == volume.fh.cdexp_note and said.count("opened by the copy") == 1
    assert volcheck.check_boot(volume, disk)["offset"] == at and history.volume_serial(volume)
    assert allocation.survey(volume).records > 10


def test_what_boot_holds_is_not_taken_from_the_copy(tmp_path):
    volume, _, _ = _built(_damage(_with_copy(), "zeros"), tmp_path)
    assert volume.fs.mft.get(7).open().read(512) == bytes(512)
    volume, _, _ = _built(_damage(_with_copy(), "unreadable"), tmp_path)
    with pytest.raises(OSError):
        volume.fs.mft.get(7).open().read(512)


def test_the_copy_of_a_volume_made_larger_is_just_past_the_partition():
    data = _with_copy()
    size = len(data) - 512
    data[:512] = bytes(512)
    disk = BadDisk(bytes(1 << 20) + bytes(data))
    fh = SubFile(disk, 1 << 20, size)
    assert detect_filesystem(fh)[0] == "ntfs" and f"at byte {size}, just after the volume" in fh.cdexp_note


@pytest.mark.parametrize("fixture", ["fat32", "ext4", "luks", "swap", "bitlocker", "lvm", "damaged-fat", "damaged-xfs"])
def test_a_volume_formatted_again_is_what_it_is_now(fixture):
    """The end of the volume keeps the copy of the NTFS volume that was there."""
    data = _with_copy()
    fat = bytearray(512)
    fat[:3], fat[510:512] = b"\xeb\x58\x90", b"\x55\xaa"
    struct.pack_into("<HBHBHHBH", fat, 11, 512, 1, 32, 2, 0, 0, 0xF8, 0)
    struct.pack_into("<II", fat, 32, len(data) // 512, 1000)
    if fixture == "fat32" or fixture == "ext4":
        name = {"fat32": "fat32-raw", "ext4": "ext4-raw"}[fixture]
        found = [p for p in FIXTURES.glob("*.img.gz") if name.split("-")[0][:3] in p.name]
        for path in found:
            new = gzip.decompress(path.read_bytes())
            kind = detect_filesystem(SubFile(BadDisk(new), 0, len(new)))[0]
            if kind == ("fat" if fixture == "fat32" else "ext") and len(new) <= len(data) - 512:
                data[:len(new)] = new
                break
        else:
            pytest.skip("no small fixture of that file system")
    elif fixture == "luks":
        data[:512] = b"LUKS\xba\xbe\0\2".ljust(512, b"\0")
    elif fixture == "bitlocker":
        data[:512] = b"\xeb\x58\x90-FVE-FS-".ljust(512, b"\0")
    elif fixture == "swap":
        data[:4096] = bytes(4086) + b"SWAPSPACE2"
    elif fixture == "lvm":
        data[:4096] = bytes(512) + b"LABELONE".ljust(3584, b"\0")
    elif fixture == "damaged-fat":
        data[:512] = fat
        data[512:MFT] = bytes(MFT - 512)
    else:
        data[:2048] = b"XFSB".ljust(2048, b"\0")
    fh = SubFile(BadDisk(bytes(data)), 0, len(data))
    kind = detect_filesystem(fh)[0]
    assert kind != "ntfs" and getattr(fh, "cdexp_boot", None) is None
    assert kind == {"fat32": "fat", "ext4": "ext"}.get(fixture, kind)
    assert "boot sector's copy" not in (getattr(fh, "cdexp_note", None) or "")


def test_a_copy_by_which_nothing_opens_is_only_said():
    data = bytearray(len(_with_copy()))
    data[-512:] = _with_copy()[-512:]
    fh = SubFile(BadDisk(bytes(data)), 0, len(data))
    assert detect_filesystem(fh) == (None, None)
    assert "no NTFS volume opens by it" in fh.cdexp_note and getattr(fh, "cdexp_boot", None) is None


def test_a_volume_opened_without_a_part_says_so(tmp_path):
    """Its description and its `trouble`, not only the build of its index."""
    at = MFT + 5 * 1024
    disk = BadDisk(_image(), range(at, at + 512))
    vol, = volumes(disk)
    assert vol.fs_type == "ntfs" and "opened without" in vol.trouble and vol.trouble in vol.description


def test_a_source_that_does_not_answer_for_the_copy_is_raised():
    data = _with_copy()
    data[:512] = bytes(512)
    disk = BadDisk(bytes(data), range(len(data) - 512, len(data)), lambda _at: RemoteError("no answer"))
    with pytest.raises(RemoteError):
        detect_filesystem(SubFile(disk, 0, disk.size))
    with pytest.raises(RemoteError):
        mftmirror.backup_boot(disk, disk.size)


def test_a_gpt_that_is_whole_is_newer_than_the_copy():
    data = _with_copy()
    data[:512] = bytes(512)
    whole = Volume("0", 0, len(data), "whole disk", SubFile(BadDisk(bytes(data)), 0, len(data)))
    assert disk_module._whole_disk_use([whole]) is None


def _damaged_volume(record: int):
    at = MFT + record * 1024
    disk = BadDisk(_image(), range(at, at + 512))
    volume = Volume("0", 0, disk.size, "", SubFile(disk, 0, disk.size))
    volume.fs_type, volume.fs = detect_filesystem(volume.fh)
    return volume, disk


def _folder_record() -> int:
    from cdexp.mftfast import parse_mft

    volume, _ = _damaged_volume(1 << 20)
    records = parse_mft(volume.fs.mft.get(0).open(), 1024)
    return next(n for n, r in records.items() if n > 30 and r.in_use and r.si)


def test_the_checks_go_on_past_a_record_that_cannot_be_read():
    """check-volume and check-times ended with the read error."""
    record = _folder_record()
    volume, disk = _damaged_volume(record)
    sound, sound_disk = _damaged_volume(1 << 20)
    before, after = allocation.survey(sound), allocation.survey(volume)
    assert (before.damaged, after.damaged) == (0, 1) and after.records == before.records - 1
    coverage, findings = extendcheck.check(volume, {}, lambda _: None)
    assert coverage["damaged"].startswith("1 MFT record(s)")
    assert "damaged" not in extendcheck.check(sound, {}, lambda _: None)[0]
    copies = [history.Copy("older", volume, disk, None, 1, live=False), history.Copy("live", sound, sound_disk, None, 1, live=True)]
    report = history.check_history(copies, None, {}, set(), None, lambda _: None)
    assert report.coverage["MFT records damaged, not all compared"] == {"older": 1} and not report.findings


def test_an_index_entry_for_a_damaged_record_is_no_change_outside_ntfs(monkeypatch):
    record = _folder_record()
    entry = SimpleNamespace(key=struct.pack("<IQ", 0xA000000C, record | 1 << 48), data=b"")
    monkeypatch.setattr(extendcheck, "_entries", lambda fs, path, name: [entry] if name == "$R" else None)
    assert extendcheck.check(_damaged_volume(record)[0], {}, lambda _: None)[1] == []
    assert extendcheck.check(_damaged_volume(1 << 20)[0], {}, lambda _: None)[1]    # the same entry, of a sound record


def _no_records(mirror: bool) -> bytearray:
    """ntfs-traps with zeros for the whole of $MFT; $MFTMirr's copy of its first records left, or not."""
    data = bytearray(_image())
    fs = mftmirror.open_ntfs(BadDisk(bytes(data)))[0]
    for start, count in fs.mft.get(0).dataruns():
        data[start * fs.cluster_size:(start + count) * fs.cluster_size] = bytes(count * fs.cluster_size)
    if not mirror:
        at = mftmirror.layout(BadDisk(bytes(data))).mirror
        data[at:at + 4096] = bytes(4096)
    return data


@pytest.mark.parametrize("mirror, why", [(True, "$MFT holds no record, but for the first ones"),
                                         (False, "neither copy of the record")])
def test_a_volume_without_a_record_is_no_volume_and_said(mirror, why):
    vol, = volumes(BadDisk(bytes(_no_records(mirror))))
    assert vol.fs_type is None and vol.fs is None
    assert f"an NTFS boot sector, but no volume opens by it: {why}" in vol.description


def test_a_long_mft_whose_start_holds_nothing_is_opened_and_said(monkeypatch):
    monkeypatch.setattr(mftmirror, "LOOKED_AT", 0)
    vol, = volumes(BadDisk(bytes(_no_records(True))))
    assert vol.fs_type == "ntfs" and "opened without any file" in vol.trouble


def test_a_whole_boot_sector_is_not_called_damaged():
    data = _with_copy()
    geometry = mftmirror.layout(BadDisk(bytes(data)))
    for at in (geometry.mft, geometry.mirror):
        data[at:at + 4096] = bytes(4096)
    vol, = volumes(BadDisk(bytes(data)))
    assert vol.fs_type is None and "sector 0" not in vol.description and "neither copy" in vol.description


def test_an_mft_given_up_says_so(tmp_path, monkeypatch):
    disk = BadDisk(_image(), range(MFT + 40 * 1024, MFT + 41 * 1024))
    monkeypatch.setattr(allocation, "MAX_TABLE", 2)
    monkeypatch.setattr("cdexp.damaged.MAX_TABLE", 2)
    volume, _, said = _built(disk, tmp_path)
    assert "or was not looked at: too many reads of $MFT failed" in said
    survey = allocation.survey(volume)
    assert survey.given_up and survey.damaged


@pytest.mark.parametrize("partitioned", [False, True])
def test_the_api_says_that_a_volume_was_opened_by_the_copy(server, tmp_path, partitioned):  # noqa: F811
    """The browser and the MCP server get it in the volume's description."""
    data = _with_copy()
    data[:512] = bytes(512)
    if partitioned:
        table = bytearray(1 << 20)
        table[446:462] = struct.pack("<B3sB3sII", 0, bytes(3), 7, bytes(3), 2048, len(data) // 512)
        table[510:512] = b"\x55\xaa"
        data = table + data
    path = tmp_path / "x.img"
    path.write_bytes(data)
    server.json("POST", "/api/disks", {"name": "x", "url": str(path)}, expect=201)
    vol, = [v for v in server.json("GET", "/api/disks/x")["volumes"] if v["fs_type"] == "ntfs"]
    assert "opened by the copy of the NTFS boot sector" in vol["description"]
