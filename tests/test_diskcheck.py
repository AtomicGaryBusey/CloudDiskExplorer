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
    # the rest outside partitions said as zeros, not left to a search (the MCP server's round r1218)
    rest = report["outside partitions, the rest"]
    unpartitioned = report["unpartitioned bytes"]
    written = report["written outside partitions"]
    assert rest == f"{unpartitioned - written} bytes read as zeros (or were never written)" and written > 0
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
    assert kinds[11 * MiB + 512] .startswith("a GPT header outside every partition (most likely stale")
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


def _fat32_boot(hidden: int, total: int = 7821280) -> bytes:
    """A FAT32 boot sector as rm#2's earlier one (CFReDS Data Leakage case): 22 reserved sectors, two FATs of 1909
    sectors, FSInfo at 1, backup at 6."""
    raw = bytearray(512)
    raw[:3] = b"\xeb\x00\x90"
    struct.pack_into("<HBHBHHBHHHII", raw, 11, 512, 32, 22, 2, 0, 0, 0xF8, 0, 63, 128, hidden, total)
    struct.pack_into("<IHHIHH", raw, 36, 1909, 0, 0, 2, 1, 6)
    raw[71:90] = b"OLD STICK  FAT32   "
    raw[510:] = b"\x55\xaa"
    return bytes(raw)


def test_boot_sectors_of_unlisted_file_systems_are_named_and_linked(env, tmp_path, capsys):
    disk = _copy("luks-detached.img.gz", tmp_path)       # its first partition starts at 1 MiB
    boot = _fat32_boot(32)
    info = b"RRaA" + bytes(480) + b"rrAa" + bytes(22) + b"\x55\xaa"
    gone = _fat32_boot(1024)                             # a second one whose boot sector was wiped: backup at 1024+6
    not_boot = bytearray(512)
    not_boot[:4], not_boot[510:] = b"\xfa\x33\xc0\x8e", b"\x55\xaa"   # boot code with 55 AA but no parameter block
    with open(disk, "r+b") as fh:
        for offset, data in ((16384, boot), (16896, info), (16384 + 6 * 512, boot),
                             (16384 + 22 * 512, b"\xf8\xff\xff\x0f\xff\xff\xff\x0f"), ((1024 + 6) * 512, gone),
                             (16 * 512, bytes(not_boot))):
            fh.seek(offset)
            fh.write(data)
    report = _report(["check-disk", str(disk)])
    what = {r["offset"]: r["what"] for r in report["regions"]}
    assert what[16384].startswith("boot sector of a FAT32 file system of 4004495360 bytes labelled 'OLD STICK' the "
                                  "partition table does not list; open it with -v at:16384:4004495360; it overlaps")
    assert what[16896] == "the FSInfo sector of the FAT32 file system at 16384 (see its boot sector)"
    assert what[16384 + 6 * 512].startswith("the backup boot sectors of the FAT32 file system at 16384")
    assert what[16384 + 22 * 512].startswith("the FATs of the FAT32 file system at 16384")
    assert what[(1024 + 6) * 512].startswith("backup boot sector of a FAT32 file system of 4004495360 bytes labelled "
                                             "'OLD STICK' whose boot sector at 524288 is gone")
    assert what[16 * 512] == "unexplained"
    assert [(f["offset"], f["boot_sector_found"]) for f in report["file systems not listed"]] == [
        (16384, "yes"), (524288, "backup only")]
    capsys.readouterr()
    cli.main(["check-disk", str(disk)])
    notes = capsys.readouterr().err
    assert "a FAT32 file system the partition table does not list is at 16384, over partition" in notes
    assert "at 524288 (only its backup boot sector is left)" in notes
    # Both FAT32s' FATs reach the partition at 1 MiB, whose first sector (a LUKS header) is not FAT entries.
    later = [f["later"] for f in report["file systems not listed"]]
    assert [[(item["partition"], item["earlier"]) for item in found] for found in later] == [[("0", True),
                                                                                              ("1", None)]] * 2
    assert "(earlier than partition 0: the partition starts at 1048576, inside this file system's FATs, and its " \
           "first sector does not read as them: the partition was written over them; likely earlier than partition " \
           "1, which the partition table lists (their places alone do not show which was written last))" in notes


def test_which_file_system_is_later_needs_proof(env, tmp_path):
    """Overlapping alone gives "likely earlier" (an edit of the partition table could make it say anything); so does a
    partition start inside the FATs where they still read as FAT entries (the unlisted one could be the later)."""
    disk = _copy("luks-detached.img.gz", tmp_path)
    small = bytearray(_fat32_boot(32))
    struct.pack_into("<I", small, 36, 8)                # FATs of 8 sectors: they end long before the partition
    with open(disk, "r+b") as fh:
        fh.seek(16384)
        fh.write(small)
    later = _report(["check-disk", str(disk)])["file systems not listed"][0]["later"]
    assert later[0]["earlier"] is None and later[0]["evidence"].startswith("likely earlier than partition 0")
    (tmp_path / "b").mkdir()
    disk = _copy("luks-detached.img.gz", tmp_path / "b")
    with open(disk, "r+b") as fh:
        fh.seek(16384)
        fh.write(_fat32_boot(32))
        fh.seek(1024 * 1024)                            # the partition's first sector reads as FAT entries
        fh.write(b"\xf8\xff\xff\x0f\xff\xff\xff\x0f" + bytes(504))
    assert _report(["check-disk", str(disk)])["file systems not listed"][0]["later"][0]["earlier"] is None


def test_boot_sector_fields_are_checked():
    from cdexp.diskcheck import boot_sector

    assert boot_sector(_fat32_boot(32))["fs"] == "FAT32"
    for at, value in ((11, b"\x00\x03"), (13, b"\x03"), (16, b"\x03"), (21, b"\x12")):   # sector size, cluster
        raw = bytearray(_fat32_boot(32))                                              # size, FATs, media byte
        raw[at:at + len(value)] = value
        assert boot_sector(bytes(raw)) is None
    assert boot_sector(_fat32_boot(32)[:510] + b"\0\0") is None


def test_a_declared_part_names_only_what_reads_as_it(env, tmp_path, monkeypatch):
    """A boot sector's fields cannot hide data: inside the FATs it declares, text that is no FAT's entries stays
    unexplained, as does a sector at its FSInfo's place without FSInfo's signatures. Boot sectors past MAX_BOOTS are
    named, their structures not followed."""
    from cdexp import diskcheck

    disk = _copy("luks-detached.img.gz", tmp_path)
    fats = 16384 + 22 * 512
    with open(disk, "r+b") as fh:
        for offset, data in ((16384, _fat32_boot(32)), (16896, SECRET), (fats, b"\xf8\xff\xff\x0f\xff\xff\xff\x0f"),
                             (fats + 8 * 512, SECRET), (fats + 9 * 512, struct.pack("<128I", *range(3, 131))),
                             (300 * 1024, _fat32_boot(600))):
            fh.seek(offset)
            fh.write(data)
    what = {r["offset"]: r["what"] for r in _report(["check-disk", str(disk)])["regions"]}
    assert what[16896] == "unexplained" and what[fats + 8 * 512] == "unexplained"
    assert what[fats].startswith("the FATs of") and what[fats + 9 * 512].startswith("the FATs of")   # a chain
    monkeypatch.setattr(diskcheck, "MAX_BOOTS", 1)
    report = _report(["check-disk", str(disk)])
    second = next(r["what"] for r in report["regions"] if r["offset"] == 300 * 1024)
    assert second.endswith("(more than 1 found: its other structures are not looked for)")
    assert len(report["file systems not listed"]) == 1


def test_fill_patterns_are_named(env, tmp_path):
    """Sectors of one short pattern repeated are named a fill: rm#2's 1 MiB of alternating cc 33 and c3 sectors is one
    region (MCP round 12), FF bytes erased flash or a wipe. They stay findings: a pattern can still carry data."""
    disk = _copy("luks-detached.img.gz", tmp_path)       # its first partition starts at 1 MiB
    with open(disk, "r+b") as fh:
        fh.seek(64 * 512)
        fh.write((b"\xcc\x33" * 256 + b"\xc3" * 512) * 4)
        fh.seek(200 * 512)
        fh.write(b"\xff" * 1024)
        fh.seek(300 * 512)
        fh.write(b"\xcc\x33" * 255 + b"\x00\x01")       # not quite a pattern: stays unexplained
    regions = {r["offset"]: r for r in _report(["check-disk", str(disk)])["regions"]}
    assert regions[64 * 512]["length"] == 8 * 512
    assert regions[64 * 512]["what"].startswith("unexplained: each sector one short byte pattern repeated")
    assert regions[200 * 512]["what"].startswith("unexplained: FF bytes repeated")
    assert regions[300 * 512]["what"] == "unexplained"
    # A pattern can still carry data (16 bytes a sector): a fill is named, never cleared
    report = _report(["check-disk", str(disk)])
    assert {64 * 512, 200 * 512, 300 * 512} <= {r["offset"] for r in report["regions"] if r["finding"]}
    # the first sector's pattern named, and set beside the one list of overwrite passes cdexp checks; a match is
    # the same bytes, never an attribution (the MCP server's round r1221: "likely a wipe tool's", not named)
    by = {r["offset"]: r for r in report["regions"]}
    assert by[64 * 512]["fill_pattern"] == {
        "unit": "cc 33", "same_bytes_as": None,
        "note": "matches no single-byte pass of Gutmann's method, the one list cdexp checks: not attributed"}
    assert by[200 * 512]["fill_pattern"]["same_bytes_as"] == "Gutmann's method, pass 25 (0xFF)"
    assert "does not say which tool wrote it" in by[200 * 512]["fill_pattern"]["note"]
    assert by[300 * 512]["fill_pattern"] is None
