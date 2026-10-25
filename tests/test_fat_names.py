"""FAT 8.3 names stored in capitals with DIR_NTRes case bits show in lower case, as Windows and Linux show them."""

import shutil
import subprocess
from pathlib import Path

import pytest

from cdexp import cli
from cdexp.fatfix import cased_short_name


def test_cased_short_name():
    assert cased_short_name("AGENT.LOG", 0x18) == "agent.log"
    # Only A-Z, as Windows lowers them (fastfat's Fat8dot3ToString): other letters keep their stored case
    assert cased_short_name("\u00c4GENT.\u00c9LG", 0x18) == "\u00c4gent.\u00c9lg"
    assert cased_short_name("AGENT.LOG", 0x08) == "agent.LOG"
    assert cased_short_name("AGENT.LOG", 0x10) == "AGENT.log"
    assert cased_short_name("AGENT.LOG", 0x00) == "AGENT.LOG"
    assert cased_short_name("CONFIG", 0x08) == "config"
    assert cased_short_name("İX.TXT", 0x18) == "İx.txt"   # no character becomes two


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


# name on the image -> how its 8.3 entry stores it, and the DIR_NTRes bits macOS (like Windows) sets
NAMES = {
    "agent.log": (b"AGENT   LOG", 0x18),
    "NOTES.txt": (b"NOTES   TXT", 0x10),
    "readme.TXT": (b"README  TXT", 0x08),
    "UPPER.TXT": (b"UPPER   TXT", 0x00),
    "config": (b"CONFIG     ", 0x08),
}


@pytest.fixture
def image(tmp_path_factory):
    if not shutil.which("hdiutil"):
        pytest.skip("needs hdiutil to build the FAT test image")
    work = tmp_path_factory.mktemp("fatcase")
    dmg = work / "t.dmg"
    subprocess.run(["hdiutil", "create", "-quiet", "-size", "40m", "-fs", "MS-DOS FAT32", "-volname", "CASE",
                    "-layout", "MBRSPUD", "-type", "UDIF", str(dmg)], check=True)
    out = subprocess.run(["hdiutil", "attach", "-nobrowse", str(dmg)], check=True, capture_output=True, text=True,
                         encoding="utf-8")
    mount = Path([line.split("\t")[-1].strip() for line in out.stdout.splitlines() if "/Volumes/" in line][0])
    try:
        (mount / "config").mkdir()
        for name in NAMES:
            if name != "config":
                (mount / "config" / name).write_text(f"this is {name}\n", encoding="utf-8")
        for junk in mount.rglob("._*"):
            junk.unlink()
    finally:
        subprocess.run(["hdiutil", "detach", "-quiet", str(mount)], check=True)
    subprocess.run(["hdiutil", "convert", "-quiet", str(dmg), "-format", "UDTO", "-o", str(work / "t")], check=True)
    return work / "t.cdr"


def test_short_names_keep_their_case(env, image, capsys):
    raw = image.read_bytes()
    for stored, bits in NAMES.values():   # the image really uses the bits, with no long name to fall back on
        at = raw.find(stored)
        assert at >= 0 and raw[at + 12] & 0x18 == bits, stored
        assert raw[at - 32 + 11] != 0x0F, stored
    cli.main(["ls", str(image), "/"])
    assert "config/" in capsys.readouterr().out.split()
    cli.main(["ls", str(image), "/config"])
    listed = capsys.readouterr().out
    for name in NAMES:
        if name != "config":
            assert name in listed.split(), name
    cli.main(["cat", str(image), "/CONFIG/AGENT.LOG"])   # FAT paths still resolve in any case
    assert capsys.readouterr().out == "this is agent.log\n"
