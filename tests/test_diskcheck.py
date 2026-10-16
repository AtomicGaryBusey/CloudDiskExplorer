"""check-disk (space outside every partition) and check-volume's slack: planted data is reported and exported,
known structures are explained. Real Azure disks: see cdexp/diskcheck.py and docs/forensics/ntfs-edge-cases.md.
"""

import gzip
import io
import json
import struct
from contextlib import redirect_stdout
from pathlib import Path

import pytest

from cdexp import cli
import fixturecopy

FIX = Path(__file__).parent / "fixtures"
SECRET = b"hidden outside every partition".ljust(512, b"\0")
MiB = 1 << 20


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


def _copy(name: str, tmp: Path) -> Path:
    path = tmp / name.removesuffix(".gz")
    with gzip.open(FIX / name) as src, open(path, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    return path


def _report(args) -> dict:
    buffer = io.StringIO()
    with redirect_stdout(buffer):
        cli.main([*args, "--json"])
    return json.loads(buffer.getvalue())


def test_a_clean_disk_has_nothing_unexplained(env, tmp_path):
    disk = _copy("luks-detached.img.gz", tmp_path)  # MBR: FAT at 1 MiB, LUKS data at 3 MiB, 12 MiB disk
    report = _report(["check-disk", str(disk)])
    assert report["unexplained"] == "0 region(s), 0 bytes"
    assert report["written ranges from"] == "a scan for non-zero sectors"
    assert [r["what"] for r in report["regions"]] == ["MBR"]


def test_planted_data_is_reported_and_exported(env, tmp_path):
    disk = _copy("luks-detached.img.gz", tmp_path)
    stale = bytearray(512)
    stale[:8] = b"conectix"
    stale[0x1C:0x20] = b"wa\0\0"
    struct.pack_into(">QQ", stale, 0x28, 11 * MiB, 11 * MiB)
    with open(disk, "r+b") as fh:
        fh.seek(100 * 512)            # in the boot loader area, which Windows leaves empty
        fh.write(SECRET)
        fh.seek(11 * MiB)             # a stale VHD footer at an earlier end of the disk
        fh.write(stale)
        fh.seek(11 * MiB + 64 * 1024)  # after the last partition
        fh.write(SECRET)
    out = tmp_path / "out"
    report = _report(["check-disk", str(disk), "--extract", str(out)])
    found = [(r["offset"], r["length"]) for r in report["regions"] if r["finding"]]
    assert found == [(100 * 512, 512), (11 * MiB + 64 * 1024, 512)]
    stale_row = next(r for r in report["regions"] if r["offset"] == 11 * MiB)
    assert stale_row["what"].startswith("stale VHD footer for a 0.011 GiB disk (creator 'wa') at the end of a disk")
    assert {p.name for p in out.iterdir()} == {f"outside-{100 * 512}-512.bin", f"outside-{11 * MiB + 65536}-512.bin"}
    assert (out / f"outside-{100 * 512}-512.bin").read_bytes() == SECRET
    assert {e["sha256"] for e in report["extracted"]} == {__import__("hashlib").sha256(SECRET).hexdigest()}
    buffer = io.StringIO()
    with redirect_stdout(buffer):
        cli.main(["check-disk", str(disk)])
    flagged = [line.split()[1] for line in buffer.getvalue().splitlines() if line.startswith("!")]
    assert flagged == [str(100 * 512), str(11 * MiB + 64 * 1024)]


def test_a_stale_gpt_header_explains_its_entries(env, tmp_path):
    disk = _copy("luks-detached.img.gz", tmp_path)
    header = bytearray(512)
    header[:8] = b"EFI PART"
    entries_lba = (11 * MiB) // 512
    struct.pack_into("<QII", header, 0x48, entries_lba, 4, 128)
    entry = bytes(range(1, 129))
    with open(disk, "r+b") as fh:
        fh.seek(11 * MiB)
        fh.write(entry * 4)
        fh.seek(11 * MiB + 512)
        fh.write(header)
    report = _report(["check-disk", str(disk)])
    kinds = {r["offset"]: r["what"] for r in report["regions"]}
    assert kinds[11 * MiB].startswith("GPT partition entries of a stale GPT header")
    assert kinds[11 * MiB + 512] == "stale GPT header from an earlier size of the disk"
    assert report["unexplained"] == "0 region(s), 0 bytes"


def test_file_system_slack_is_checked_and_exported(env, tmp_path):
    volume = _copy("ntfs-slack.img.gz", tmp_path)  # ntfs-3g: 16383 sectors, 4 KiB clusters, backup boot at the end
    clean = _report(["check-volume", str(volume)])
    assert clean["coverage"]["slack"] == "file system slack 3584 B, 0 non-zero; volume slack 0 B, 0 non-zero"
    assert not [f for f in clean["findings"] if f["check"] == "slack"]
    with open(volume, "r+b") as fh:
        fh.seek(2047 * 4096)  # after the last whole cluster
        fh.write(b"slack secret")
    out = tmp_path / "slack"
    report = _report(["check-volume", str(volume), "--extract-slack", str(out)])
    finding = next(f for f in report["findings"] if f["check"] == "slack")
    assert "12 non-zero bytes in the file system slack (3584 bytes at byte 8384512" in finding["detail"]
    exported = next(e for e in report["extracted"] if e["kind"] == "file system slack")
    assert Path(exported["file"]).read_bytes().startswith(b"slack secret")


def test_vhdepref_data_is_bounded_by_its_header(env, tmp_path):
    """A 'ferP' prefetch list ends where its header says; a stale footer right after it is still found."""
    disk = _copy("luks-detached.img.gz", tmp_path)
    header = bytearray(512)
    header[:4] = b"ferP"
    struct.pack_into("<I", header, 4, 1)
    struct.pack_into("<Q", header, 0x10, 0x50)
    struct.pack_into("<I", header, 0x18, 3)
    for k, (start, length) in enumerate(((2048, 127), (4096, 63), (8192, 7))):
        struct.pack_into("<Q", header, 0x50 + 8 * k, start << 23 | length)
    stale = bytearray(512)
    stale[:8] = b"conectix"
    struct.pack_into(">Q", stale, 0x30, 11 * MiB + 512)
    with open(disk, "r+b") as fh:
        fh.seek(11 * MiB)
        fh.write(header)
        fh.write(stale)
    regions = {r["offset"]: r["what"] for r in _report(["check-disk", str(disk)])["regions"]}
    assert regions[11 * MiB].endswith("a boot prefetch list of 3 disk extents")
    assert regions[11 * MiB + 512].startswith("stale VHD footer")
