"""check-volume: the backup boot sector and clusters $BadClus marks bad.

Uses tests/fixtures/ntfs-tricks.img.gz (an NTFS volume made by ntfs-3g, with its backup boot sector in
the volume's last sector); the tests change copies of it. The real-disk results (Windows puts the copy
after the partition on extended volumes, and BitLocker encrypts it) are in docs/forensics/edge-cases.md.
"""

import gzip
import hashlib
import json
import shutil
import struct
from pathlib import Path

import pytest
from dissect.ntfs import NTFS

from cdexp import cli

FIX = Path(__file__).parent / "fixtures"
HIDDEN = b"hidden in a cluster marked bad".ljust(4096, b"\0")


@pytest.fixture(scope="module")
def image(tmp_path_factory):
    path = tmp_path_factory.mktemp("volcheck") / "ntfs.img"
    with gzip.open(FIX / "ntfs-tricks.img.gz") as src, open(path, "wb") as dst:
        shutil.copyfileobj(src, dst)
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
    shutil.copy(image, copy)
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
                                  "badclus": "0 bad cluster(s)"}


def test_changed_boot_code_is_reported(env, image, tmp_path, capsys):
    changed = tmp_path / "boot.img"
    shutil.copy(image, changed)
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
