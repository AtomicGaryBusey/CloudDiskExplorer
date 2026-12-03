"""Exporting names Windows writes only through \\\\?\\ paths: tests/fixtures/ntfs-longnames.vhd.xz, made with
make-ntfs-longnames.ps1 on Windows 11 ARM64 (2026-12-02). Two 255-unit names (Cyrillic, 510 UTF-8 bytes, which APFS
and ext4 refuse; and ASCII), a name ending in a dot, one ending in a space, a leaf whose exported path passes 260
characters, and a file in a folder named CON. ntfs-longnames.json holds each file's size and SHA-256, computed by
the script from the bytes it wrote."""

import csv
import hashlib
import json
import os
from pathlib import Path

import fixturecopy
import pytest

from cdexp import cli, files

HERE = Path(__file__).parent / "fixtures"
EXPECTED = json.loads((HERE / "ntfs-longnames.json").read_text(encoding="utf-8-sig"))["files"]


@pytest.fixture
def image(tmp_path):
    return fixturecopy.unpack(HERE / "ntfs-longnames.vhd.xz", tmp_path / "ntfs-longnames.vhd")


def test_every_file_is_exported_whole_and_renamed_where_this_platform_needs_it(tmp_path, image, monkeypatch, capsys):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    out = tmp_path.joinpath(*["o" * 30] * 3)            # deep enough that the leaf passes 260 characters
    cli.main(["cp", str(image), "/", "-r", "-o", str(out)])
    err = capsys.readouterr().err
    with open(files.io_path(out / "cdexp-manifest.csv"), encoding="utf-8") as f:
        rows = {row["path"]: row for row in csv.DictReader(f)}
    windows = os.name == "nt"
    for path, want in EXPECTED.items():
        row = rows[path]
        assert not row["notes"].startswith("NOT EXPORTED"), row["notes"]
        assert (int(row["size"]), row["sha256"]) == (want["size"], want["sha256"]), path
        with open(files.io_path(row["output"]), "rb") as f:
            assert hashlib.sha256(f.read()).hexdigest() == want["sha256"]
        name = Path(row["output"]).name
        assert files._name_length(name, windows) <= files.NAME_LIMIT
    cyrillic = next(p for p in EXPECTED if p.startswith("/Ж"))
    ascii_name = next(p for p in EXPECTED if p.startswith("/aaa"))
    deep = next(p for p in EXPECTED if p.endswith("/leaf.txt"))
    assert len(rows[deep]["output"]) > 260
    assert Path(rows[ascii_name]["output"]).name == ascii_name[1:]          # 255 units fits everywhere
    if windows:
        assert Path(rows[cyrillic]["output"]).name == cyrillic[1:]           # 255 UTF-16 units: fits NTFS
        assert Path(rows["/dot."]["output"]).name == "dot_"
        assert Path(rows["/space "]["output"]).name == "space_"
        assert Path(rows["/CON/inside.txt"]["output"]).parent.name == "_CON"
        assert "written as _CON\\inside.txt" in err                         # the renamed folder is named
    else:
        assert "~" in Path(rows[cyrillic]["output"]).name                    # 510 bytes: shortened
        assert "shortened" in rows[cyrillic]["notes"]
        assert Path(rows["/dot."]["output"]).name == "dot."
        assert Path(rows["/CON/inside.txt"]["output"]).parent.name == "CON"
