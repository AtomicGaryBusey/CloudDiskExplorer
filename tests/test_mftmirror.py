"""$MFTMirr: the mirror is compared with $MFT, and a broken $MFT record 0 is read from the mirror.

Uses tests/fixtures/ntfs-tricks.img.gz (an NTFS volume made by ntfs-3g); the tests damage copies of it.
"""

import gzip
import json
from pathlib import Path

import pytest

from cdexp import cli, mftmirror
import fixturecopy

FIX = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="module")
def image(tmp_path_factory):
    path = tmp_path_factory.mktemp("mirror") / "ntfs.img"
    with gzip.open(FIX / "ntfs-tricks.img.gz") as src, open(path, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    return path


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


def _damage(image: Path, tmp: Path, where: str, record: int) -> Path:
    copy = tmp / f"{where}{record}.img"
    fixturecopy.copy(image, copy)
    with open(copy, "r+b") as fh:
        geometry = mftmirror.layout(fh)
        base = geometry.mft if where == "mft" else geometry.mirror
        fh.seek(base + record * geometry.record)
        fh.write(b"BAAD")  # what NTFS itself writes over a record it finds corrupt
    return copy


def test_clean_volume_mirror_matches(image):
    with open(image, "rb") as fh:
        result = mftmirror.compare(fh)
        assert result == {"records": 4, "differ": []}
        assert mftmirror.describe(result) is None


def test_broken_mft_record_0_is_read_from_the_mirror(env, image, tmp_path, capsys):
    damaged = _damage(image, tmp_path, "mft", 0)
    with open(damaged, "rb") as fh:
        assert mftmirror.compare(fh)["differ"] == [{"record": 0, "mft_intact": False, "mirror_intact": True}]
    cli.main(["info", str(damaged)])
    assert "$MFT records [0] broken: opened through $MFTMirr" in capsys.readouterr().out
    cli.main(["cat", str(damaged), "/file"])  # the whole volume reads, through the mirror's record 0
    assert capsys.readouterr().out == "signed binary"
    cli.main(["check-times", str(damaged), "--only", "mftmirr", "--json"])
    report = json.loads(capsys.readouterr().out)
    assert report["coverage"]["mftmirr"]["opened through the mirror"] == [0]
    assert "the $MFT copy is broken; the mirror's is intact" in report["findings"][0]["detail"]


def test_a_changed_mirror_is_reported(env, image, tmp_path, capsys):
    damaged = _damage(image, tmp_path, "mirror", 2)
    cli.main(["check-times", str(damaged), "--only", "mftmirr", "--json"])
    findings = json.loads(capsys.readouterr().out)["findings"]
    assert len(findings) == 1 and findings[0]["path"] == "/$LogFile"
    assert "the mirror's copy is broken; the $MFT copy is intact" in findings[0]["detail"]


def test_both_copies_broken_still_fails_cleanly(env, image, tmp_path):
    damaged = _damage(image, tmp_path, "mft", 0)
    with open(damaged, "r+b") as fh:
        geometry = mftmirror.layout(fh)
        fh.seek(geometry.mirror)
        fh.write(b"BAAD")
    from cdexp.disk import detect_filesystem

    with open(damaged, "rb") as fh:
        assert detect_filesystem(fh)[0] != "ntfs"
