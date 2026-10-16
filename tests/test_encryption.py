"""Unlock a LUKS2 volume over HTTP and verify its contents (tests/fixtures/luks2.img.gz).

Built by tests/fixtures/make-luks.sh: LUKS2, passphrase "azvhd-test-passphrase", ext4 inside.
BitLocker is covered by tests/test_fvefix.py and by the Azure integration runs (docs/testing.md).
"""

import gzip
import hashlib
import io
from pathlib import Path

import pytest

from cdexp import files, index
from cdexp.blob import RemoteDisk
from cdexp.disk import UnlockError, get_volume, volumes, detect_encryption, unlock
import fixturecopy

FIXTURES = Path(__file__).parent / "fixtures"
PASSPHRASE = "azvhd-test-passphrase"


@pytest.fixture(scope="session")
def luks_image(tmp_path_factory):
    path = tmp_path_factory.mktemp("luks") / "luks2.img"
    with gzip.open(FIXTURES / "luks2.img.gz") as src, open(path, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    return path


def test_detects_luks_and_rejects_wrong_key(luks_image, range_server):
    disk = RemoteDisk(range_server(luks_image))
    vol = volumes(disk, detect=False)[0]
    assert detect_encryption(vol.fh) == "luks"
    vol.encryption = "luks"
    with pytest.raises(UnlockError):
        unlock(vol, {"passphrase": "wrong"})


def test_locked_volume_is_reported_not_parsed(luks_image, range_server):
    disk = RemoteDisk(range_server(luks_image))
    vol = get_volume(disk, "0")
    assert vol.encryption == "luks" and not vol.unlocked and vol.fs is None


def test_unlock_index_and_extract(luks_image, range_server, tmp_path):
    disk = RemoteDisk(range_server(luks_image), cache_dir=tmp_path / "cache")
    vol = get_volume(disk, "0", keys={"0": {"passphrase": PASSPHRASE}})
    assert vol.unlocked and vol.fs_type == "ext"
    assert vol.offset == 1024 * 1024  # data segment starts after the 1 MiB LUKS2 header area
    vol.fh.seek(0)
    plain_head = vol.fh.read(4096)
    assert plain_head  # planners prefetch ciphertext at vol.offset; the decrypting stream reads the same place
    assert disk.prefetch_ranges([(vol.offset, 4096)]) == 0  # already cached by the read above
    index.build_index(vol, disk, tmp_path / "index.sqlite", log=lambda *_: None)
    idx = index.open_index(tmp_path / "index.sqlite")
    expected = dict(line.split()[::-1] for line in (FIXTURES / "luks2.sha256").read_text(encoding="utf-8").splitlines())
    for name, digest in expected.items():
        entry = idx.lookup("/" + name)
        out = io.BytesIO()
        assert files.extract(vol, disk, entry, out)["sha256"] == digest
