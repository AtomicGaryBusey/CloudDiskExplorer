"""A RAR 7 member with a 4,224 MiB dictionary, unpacked by RARLAB's unrar, which takes about 4 GB of memory: in a file of its
own, which tools/ci.py runs alone, after the suite's other parts (beside three of them it was 14.2 GB on Linux ARM64,
2026-12-27)."""

import hashlib
import shutil
import tempfile
from pathlib import Path

import pytest

from cdexp.archive import open_archive

FAR = Path(__file__).parent / "fixtures" / "archives" / "rar7" / "far-md8g.rar"


def test_a_rar7_member_with_a_4_gib_dictionary_is_read_through_unrar(monkeypatch, tmp_path):
    unrar = shutil.which("unrar")
    if unrar is None or shutil.disk_usage(tmp_path).free < 40 << 30:
        pytest.skip("unrar is not installed (or under 40 GiB free): the 4.4 GB member is not unpacked")
    monkeypatch.setenv("PATH", str(Path(unrar).parent))
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    digest = hashlib.sha256()
    with open(FAR, "rb") as fh:
        fs = open_archive(fh)
        (member,) = list(fs.entries())
        with fs.open(member) as out:
            for block in iter(lambda: out.read(1 << 22), b""):
                digest.update(block)
    assert digest.hexdigest() == "196a8422faf7c62115ab4f2dcb4d496ca9462f731d0c7a2562fd68996b989e06"
