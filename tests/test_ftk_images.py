"""Disk images FTK Imager 3.1.1's command line made (tests/fixtures/ftk311.tar.xz, make-ftk311.ps1): SMART (EWF-S01),
and E01s with AD encryption (ADCRYPT), by password and to a test certificate (its private key, made for these images
only, in ftk311.json). Each reads as the disk it was made from (ntfs-meta). A split (5 MB) E01, plain and encrypted,
is tested when CDEXP_FTK_LOCAL names the folder holding it (12 MB of random bytes: kept out of the repository)."""

import base64
import hashlib
import json
import os
import tarfile
from pathlib import Path

import pytest

from cdexp import ad1, cli
from test_gui import env  # noqa: F401 (fixture)

FIXTURES = Path(__file__).parent / "fixtures"
EXPECTED = json.loads((FIXTURES / "ftk311.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def images(tmp_path_factory):
    folder = tmp_path_factory.mktemp("ftk311")
    with tarfile.open(FIXTURES / "ftk311.tar.xz") as tar:
        tar.extractall(folder, filter="data")
    return folder


def _sha256(path: str, keys=None) -> str:
    disk = cli.open_any(path, keys)
    try:
        return hashlib.sha256(disk.read()).hexdigest()
    finally:
        disk.close()


def test_smart_reads_and_its_times_are_utc(images, env):  # noqa: F811
    """SMART's tables have no footer after their entries (the chunks follow): it was refused for a checksum it does
    not have. FTK Imager 3 writes the header's times in UTC, not local time as EnCase does."""
    assert _sha256(str(images / "smart.s01")) == EXPECTED["disk_sha256"]
    disk = cli.open_any(str(images / "smart.s01"))
    try:
        said = disk.describe()
        assert said.startswith("SMART image (EWF-S01") and EXPECTED["acquired"] + " (FTK Imager writes UTC here" in said
    finally:
        disk.close()


def test_an_ad_encrypted_e01_by_password(images, env):  # noqa: F811
    path = str(images / "encpw.E01")
    with pytest.raises(ad1.Ad1Locked, match="AD1, E01 or SMART image"):
        cli.open_any(path)
    with pytest.raises(ad1.Ad1Locked, match="password does not unlock this AD-encrypted image"):
        cli.open_any(path, {"image": {"password": "wrong"}})
    assert _sha256(path, {"image": {"password": EXPECTED["password"]}}) == EXPECTED["disk_sha256"]


def test_an_ad_encrypted_e01_to_a_certificate(images, env):  # noqa: F811
    key = base64.b64decode(EXPECTED["test_private_key_der_base64"])
    assert _sha256(str(images / "enccert.E01"), {"image": {"keyfile": key}}) == EXPECTED["disk_sha256"]


@pytest.mark.skipif(not os.environ.get("CDEXP_FTK_LOCAL"), reason="CDEXP_FTK_LOCAL names the folder of the split E01s")
@pytest.mark.parametrize("name,keys", [("fragplain.E01", None),
                                       ("fragpw.E01", {"image": {"password": "cdexp-test-only"}})])
def test_split_e01_plain_and_encrypted(name, keys, env):  # noqa: F811
    """Only the first segment of an encrypted set has the ADCRYPT header; each is AES-CTR with its place in the set
    in the counter."""
    folder = Path(os.environ["CDEXP_FTK_LOCAL"])
    want = hashlib.sha256((folder / "rand.img").read_bytes()).hexdigest()
    assert _sha256(str(folder / name), keys) == want



def test_ftk_imager_4_e01_utc_and_aff_local(tmp_path, env):  # noqa: F811
    """FTK Imager 4.2.2.0's GUI (tests/fixtures/ftk422.tar.xz) on the same disk, at UTC-7, its report saying the
    acquisition started at 20:17:29 local: its E01 header holds 3 17 29 (UTC, as 3.1.1's), its AFF 20:17:29 (local).
    Each image reads as the disk."""
    with tarfile.open(FIXTURES / "ftk422.tar.xz") as tar:
        tar.extractall(tmp_path, filter="data")
    e01 = cli.open_any(str(tmp_path / "v422-e01.E01"))
    aff = cli.open_any(str(tmp_path / "v422-aff.aff"))
    try:
        assert hashlib.sha256(e01.read()).hexdigest() == EXPECTED["disk_sha256"]
        assert hashlib.sha256(aff.read()).hexdigest() == EXPECTED["disk_sha256"]
        assert "acquired 2026-10-25 03:17:29 UTC (FTK Imager writes UTC here" in e01.describe()
        assert "acquired '2026-10-24 20:17:29' (the acquiring computer's local time" in aff.describe()
    finally:
        e01.close()
        aff.close()



def test_ftk_imager_8_3_the_same_and_named_as_checked(tmp_path, env):  # noqa: F811
    """FTK Imager 8.3.0.27, its report 21:38:41 local at UTC-7: E01 header 4 38 40 (UTC), AFF 21:38:41 (local)."""
    with tarfile.open(FIXTURES / "ftk422.tar.xz") as tar:
        tar.extractall(tmp_path, filter="data")
    e01 = cli.open_any(str(tmp_path / "v83-e01.E01"))
    aff = cli.open_any(str(tmp_path / "v83-aff.aff"))
    try:
        assert hashlib.sha256(e01.read()).hexdigest() == EXPECTED["disk_sha256"]
        assert hashlib.sha256(aff.read()).hexdigest() == EXPECTED["disk_sha256"]
        assert "acquired 2026-10-25 04:38:40 UTC (FTK Imager writes UTC here" in e01.describe()
        assert "not checked" not in e01.describe() and "not checked" not in aff.describe()
        assert "acquired '2026-10-24 21:38:41' (the acquiring computer's local time" in aff.describe()
    finally:
        e01.close()
        aff.close()
