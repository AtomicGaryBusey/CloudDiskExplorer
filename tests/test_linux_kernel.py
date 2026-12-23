"""The Linux file system readers against Linux: each tests/fixtures/kernel-NAME.img.xz was made and then read by a real
kernel (6.8, in a VM: tests/linuxvm/recipes.py says step by step), and kernel-NAME.json.xz is what it saw: every
name, time, link target, size and SHA-256. The same comparison as tests/linuxvm runs on random file systems."""

import hashlib
import json
import lzma
import sys
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def differences(tmp_path, monkeypatch):
    """compared(NAME) -> [(class, path, detail)] of everything cdexp says otherwise than Linux."""
    from cdexp import cli

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    monkeypatch.syspath_prepend(str(FIXTURES.parent / "linuxvm"))
    import compare

    def compared(name):
        seen = json.loads(lzma.decompress((FIXTURES / f"kernel-{name}.json.xz").read_bytes()))
        data = lzma.decompress((FIXTURES / f"kernel-{name}.img.xz").read_bytes())
        assert hashlib.sha256(data).hexdigest() == seen["sha256"]
        image = tmp_path / f"{name}.img"
        image.write_bytes(data)
        return compare.compare(seen, str(image))["differences"]
    yield compared
    for module in ("compare", "filesystems"):
        sys.modules.pop(module, None)


def of(found, *words):
    return [d for d in found if any(d[0].endswith(w) for w in words)]


def test_ext_times_before_1970_and_past_2038(differences):
    """Seconds were read as unsigned: 2^32 s too late before 1970 and in the later epochs."""
    assert of(differences("ext4"), "mtime", "atime", "ctime", "btime") == []


@pytest.mark.parametrize("name", ["xfs-v4", "xfs-v5"])
def test_xfs_times_before_1970_and_no_birth_time_in_version_4(differences, name):
    """Seconds were read as unsigned, and a version 4 inode's data fork as a birth time."""
    assert of(differences(name), "mtime", "atime", "ctime", "btime", "btime only in cdexp") == []


@pytest.mark.parametrize("name", ["ext4", "xfs-v4", "xfs-v5"])
def test_link_target_not_utf_8_is_written_as_names_are(differences, name):
    """A name's byte E9 is shown as \\xe9; a link's target had \\uDCE9, so it did not match the name it leads to."""
    assert of(differences(name), "link target") == []
