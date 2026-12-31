"""What macOS's privacy settings refuse, as a person meets it: the message names the cause and the way out, and a set whose folder
may not be listed still says that a part is missing."""

import errno
import gzip
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from cdexp import applesparse, blob, macprivacy, parts, unread

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "tests" / "fixtures" / "fat16-zip.img.gz"
UNLISTED = pytest.mark.skipif(sys.platform == "win32" or not hasattr(os, "geteuid") or os.geteuid() == 0,
                              reason="needs a folder whose modes refuse its listing to this user")


def refused():
    return PermissionError(errno.EPERM, "Operation not permitted", "/Volumes/CASE/disk.img")


def test_on_a_mac_the_refusal_says_what_to_do(monkeypatch):
    monkeypatch.setattr(sys, "platform", "darwin")
    said = macprivacy.explained(refused())
    assert isinstance(said, PermissionError) and said.errno == errno.EPERM and said.filename == "/Volumes/CASE/disk.img"
    assert "Privacy & Security" in str(said) and "Full Disk Access" in str(said) and "Operation not permitted" in str(said)
    own = PermissionError(errno.EACCES, "Permission denied", "/x")
    assert macprivacy.explained(own) is own                     # the file's own permissions: another cause
    monkeypatch.setattr(sys, "platform", "linux")
    exc = refused()
    assert macprivacy.explained(exc) is exc


def test_a_refused_read_says_nothing_of_the_bytes():
    assert unread.unanswered(refused()) is not None
    assert unread.unanswered(OSError(errno.EIO, "Input/output error")) is None


@UNLISTED
@pytest.mark.parametrize("missing, said", [(2, True), (None, False)])
def test_a_set_whose_folder_cannot_be_listed_still_says_what_is_missing(tmp_path, missing, said):
    folder = tmp_path / "set"
    folder.mkdir()
    for n in (1, 2, 3):
        if n != missing:
            (folder / f"disk.{n:03d}").write_bytes(bytes(4096))
    first = str(folder / "disk.001")
    found = [first] if missing else [str(folder / f"disk.{n:03d}") for n in (1, 2, 3)]
    listed = parts.missing(first, found)
    folder.chmod(0o300)
    try:
        with pytest.raises(PermissionError):
            os.listdir(folder)
        assert parts.missing(first, found) == listed
    finally:
        folder.chmod(0o700)
    assert bool(listed) == said and (not said or "disk.002 is missing" in listed)


@UNLISTED
def test_a_sparse_bundles_refused_file_is_not_called_a_link(tmp_path):
    bands = tmp_path / "b.sparsebundle" / "bands"
    bands.mkdir(parents=True)
    band = bands / "0"
    band.write_bytes(b"x")
    band.chmod(0)
    with pytest.raises(PermissionError):
        applesparse.local_band_opener(str(bands.parent))(str(band))


@pytest.mark.skipif(sys.platform != "darwin" or not shutil.which("sandbox-exec"), reason="macOS's sandbox refuses as its privacy does")
def test_a_real_refusal_by_macos(tmp_path):
    """macOS's sandbox gives the errors its privacy settings give (EPERM on opening and on listing, while a file's size can be asked)."""
    folder = tmp_path.resolve() / "blocked"
    folder.mkdir()
    image = folder / "disk.img"
    image.write_bytes(gzip.decompress(FIXTURE.read_bytes()))
    env = {**os.environ, "CDEXP_CONFIG": str(tmp_path / "config"), "CDEXP_CACHE": str(tmp_path / "cache"), "PYTHONPATH": str(ROOT)}
    rule = f'(version 1)(allow default)(deny file-read-data (subpath "{folder}"))'
    done = subprocess.run(["sandbox-exec", "-p", rule, sys.executable, "-m", "cdexp", "info", str(image)], env=env, cwd=ROOT,
                          capture_output=True, text=True, timeout=120)
    assert done.returncode == 2 and "Full Disk Access" in done.stderr and "disk.img" in done.stderr, done.stderr
    with blob.LocalDisk(str(image)) as disk:                    # and without the rule it opens
        assert disk.size == image.stat().st_size
