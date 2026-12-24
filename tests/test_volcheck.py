"""check-volume: the backup boot sector and clusters $BadClus marks bad.

Uses tests/fixtures/ntfs-tricks.img.gz (an NTFS volume made by ntfs-3g, with its backup boot sector in
the volume's last sector); the tests change copies of it. The real-disk results (Windows puts the copy
after the partition on extended volumes, and BitLocker encrypts it) are in docs/forensics/edge-cases.md.
"""

import gzip
import hashlib
import json
import struct
from pathlib import Path

import pytest
from dissect.ntfs import NTFS

from cdexp import cli
import fixturecopy

FIX = Path(__file__).parent / "fixtures"
HIDDEN = b"hidden in a cluster marked bad".ljust(4096, b"\0")


@pytest.fixture(scope="module")
def image(tmp_path_factory):
    path = tmp_path_factory.mktemp("volcheck") / "ntfs.img"
    with gzip.open(FIX / "ntfs-tricks.img.gz") as src, open(path, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    return path


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


def _report(capsys, *args) -> dict:
    cli.main(["check-volume", *args, "--json"])
    return json.loads(capsys.readouterr().out)


def _mark_bad(image: Path, tmp: Path) -> int:
    """Hide HIDDEN in a free cluster and mark that cluster bad, as `chkdsk /b` or a rootkit would: the
    $Bad stream of $BadClus (sparse over the whole volume) gets one allocated run there."""
    copy = tmp / "badclus.img"
    fixturecopy.copy(image, copy)
    with open(copy, "r+b") as fh:
        fs = NTFS(fh)
        bitmap = fs.mft.get("$Bitmap").open().read()
        total = len(bitmap) * 8
        lcn = next(n for n in range(total - 64, 0, -1) if not (bitmap[n // 8] >> (n % 8)) & 1)
        fh.seek(lcn * fs.cluster_size)
        fh.write(HIDDEN)
        record = 4 * fs.cluster_size + 8 * fs._record_size  # ntfs-3g puts $MFT at LCN 4
        raw = bytearray(fs.mft.get(8).data)
        attr = 288  # $DATA:$Bad, the last attribute; 80 bytes, mapping pairs at +72
        assert raw[attr:attr + 4] == b"\x80\0\0\0" and raw[attr + 0x48:attr + 0x4B] == b"\x02\xff\x1f"
        last = struct.unpack_from("<Q", raw, attr + 0x18)[0]
        runs = (b"\x02" + struct.pack("<H", lcn) + b"\x21\x01" + struct.pack("<H", lcn)
                + b"\x02" + struct.pack("<H", last - lcn) + b"\0").ljust(16, b"\0")
        raw[attr + 0x48:attr + 0x58] = runs
        struct.pack_into("<I", raw, attr + 4, 88)
        raw[attr + 88:attr + 96] = b"\xff\xff\xff\xff\0\0\0\0"
        struct.pack_into("<I", raw, 0x18, attr + 96)
        fh.seek(record + 0x18)
        fh.write(raw[0x18:0x1C])
        fh.seek(record + attr)
        fh.write(raw[attr:attr + 96])  # inside the first 510 bytes: no fixup to redo
    return lcn


def test_clean_volume(env, image, capsys):
    report = _report(capsys, str(image))
    assert report["findings"] == []
    assert report["coverage"] == {"mftmirr": "4 records compared", "boot": "match (the volume's last sector)",
                                  "badclus": "0 bad cluster(s)",
                                  "dirdata": "0 directories with an unnamed $DATA attribute",
                                  "allocation": "47 records; 0 used cluster(s) no file owns; 0 stream(s) allocated "
                                                "whole clusters beyond their size; $Boot 8192 bytes; cluster size "
                                                "4096 (default)",
                                  "ram slack": "not checked (--ram-slack)",
                                  "slack": "file system slack 3584 B, 0 non-zero; volume slack 0 B, 0 non-zero",
                                  "reparse": "0 index entries, 0 files with reparse points",
                                  "objid": "0 index entries, 0 files with object IDs"}


def test_changed_boot_code_is_reported(env, image, tmp_path, capsys):
    changed = tmp_path / "boot.img"
    fixturecopy.copy(image, changed)
    with open(changed, "r+b") as fh:
        fh.seek(0x60)
        fh.write(b"bootkit")  # the boot code, as a bootkit changes it; the backup keeps the original
    findings = _report(capsys, str(changed))["findings"]
    assert [f["check"] for f in findings] == ["boot"]
    assert "differs from the boot sector in: boot code" in findings[0]["detail"]


def test_bad_clusters_are_reported_and_exported(env, image, tmp_path, capsys):
    lcn = _mark_bad(image, tmp_path)
    out = tmp_path / "bad"
    report = _report(capsys, str(tmp_path / "badclus.img"), "--extract-bad", str(out))
    assert report["coverage"]["badclus"] == "1 bad cluster(s)"
    assert [f["check"] for f in report["findings"]] == ["badclus"]
    assert f"LCN {lcn}+1" in report["findings"][0]["detail"]
    exported = Path(report["extracted"][0]["file"])
    assert exported.read_bytes() == HIDDEN
    assert report["extracted"][0]["sha256"] == hashlib.sha256(HIDDEN).hexdigest()
    cli.main(["cat", str(tmp_path / "badclus.img"), "/file"])  # the volume still reads normally
    assert capsys.readouterr().out == "signed binary"


# -- $Extend/$Reparse and $Extend/$ObjId against the files (ntfs-slack.img.gz: ntfs-3g made a junction
#    /other/junction and gave /other/new.txt an object ID, updating both indexes as NTFS does) ---------

@pytest.fixture(scope="module")
def extend_image(tmp_path_factory):
    path = tmp_path_factory.mktemp("extend") / "ntfs.img"
    with gzip.open(FIX / "ntfs-slack.img.gz") as src, open(path, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    return path


def _patch_attribute(image: Path, tmp: Path, path: str, attr_type: int, offset: int, data: bytes) -> Path:
    """Overwrite bytes of a resident attribute's value in a copy, as a direct MFT write would (NTFS's
    $Extend indexes are left as they were). Header flags are patched with attr_type=None."""
    copy = tmp / f"patched-{attr_type}-{offset}.img"
    fixturecopy.copy(image, copy)
    with open(copy, "r+b") as fh:
        fs = NTFS(fh)
        segment = fs.mft.get(path).segment
        lcn = fs.mft.get(0).dataruns()[0][0]
        start = lcn * fs.cluster_size + segment * fs._record_size
        raw = bytes(fs.mft.get(segment).data)
        if attr_type is None:
            position = offset
        else:
            position = struct.unpack_from("<H", raw, 0x14)[0]
            while struct.unpack_from("<I", raw, position)[0] != attr_type:
                position += struct.unpack_from("<I", raw, position + 4)[0]
            position += struct.unpack_from("<H", raw, position + 0x14)[0] + offset
        assert all(p % 512 < 510 for p in range(position, position + len(data)))  # no fixup bytes
        fh.seek(start + position)
        fh.write(data)
    return copy


def test_extend_indexes_match_on_a_clean_volume(env, extend_image, capsys):
    report = _report(capsys, str(extend_image))
    assert report["findings"] == []
    assert report["coverage"]["reparse"] == "1 index entries, 1 files with reparse points"
    assert report["coverage"]["objid"] == "1 index entries, 1 files with object IDs"


def test_reparse_tag_changed_outside_ntfs(env, extend_image, tmp_path, capsys):
    changed = _patch_attribute(extend_image, tmp_path, "/other/junction", 0xC0, 0, struct.pack("<I", 0xA000000C))
    findings = _report(capsys, str(changed))["findings"]
    assert [(f["check"], f["path"]) for f in findings] == [("reparse", "/other/junction")] * 2
    assert "lists reparse point 0xA0000003 (MOUNT_POINT (junction)), but the file has 0xA000000C (SYMLINK)" \
        in findings[0]["detail"]
    assert "which $Extend/$Reparse doesn't list" in findings[1]["detail"]


def test_file_removed_outside_ntfs(env, extend_image, tmp_path, capsys):
    freed = _patch_attribute(extend_image, tmp_path, "/other/junction", None, 0x16, b"\x02\x00")  # dir, not in use
    findings = _report(capsys, str(freed))["findings"]
    assert [f["check"] for f in findings] == ["reparse"]
    assert "but that MFT record is free" in findings[0]["detail"]


def test_object_id_changed_outside_ntfs(env, extend_image, tmp_path, capsys):
    changed = _patch_attribute(extend_image, tmp_path, "/other/new.txt", 0x40, 0, b"\xde\xad\xbe\xef")
    findings = _report(capsys, str(changed))["findings"]
    assert [(f["check"], f["path"]) for f in findings] == [("objid", "/other/new.txt")] * 2
    assert "lists object ID 00112233445566778899aabbccddeeff for this file, but its $OBJECT_ID is deadbeef" \
        in findings[0]["detail"]
    assert "which $Extend/$ObjId doesn't list for it" in findings[1]["detail"]


def test_a_system_records_reparse_point_is_compared_as_it_is(monkeypatch):
    """The engineering review's D-516 (2026-12-15): records below 24 were left out of the files' reparse tags but not
    out of the index comparison, so an index entry for a system record that has that very tag was "changed outside
    NTFS". Its tag is read; that it is indexed is still not required of a system record."""
    import types

    from cdexp import extendcheck

    record = types.SimpleNamespace(in_use=True, segment=11, sequence=11, reparse_tag=0xA0000003, attributes=None,
                                   object_id=None)
    key = struct.pack("<IQ", 0xA0000003, 11 | (11 << 48))
    monkeypatch.setattr(extendcheck, "parse_mft", lambda stream, size, corrupt=None: {11: record})
    monkeypatch.setattr(extendcheck, "_entries", lambda fs, path, name: [types.SimpleNamespace(key=key)]
                        if name == "$R" else None)
    fs = types.SimpleNamespace(mft=types.SimpleNamespace(get=lambda n: types.SimpleNamespace(open=lambda: None)),
                               _record_size=1024)
    _, findings = extendcheck.check(types.SimpleNamespace(fs=fs), {11: "/$Extend"}, lambda m: None)
    assert findings == [], findings
