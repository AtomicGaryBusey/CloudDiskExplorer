"""Damaged inputs (cli.md "The index" NTFS details, "check-archive", "Archives"; evidence-handling.md "Hostile
evidence"). Copies of fixtures, or inputs made here, are damaged; the documentation promises a refusal or a
report, never other data read silently.
"""

import gzip
import hashlib
import json
import re
import zipfile
from pathlib import Path

import pytest

import bb_builders as b
from conftest import FIXTURES

MANIFEST = json.loads((FIXTURES / "manifest.json").read_text(encoding="utf-8"))
NTFS_AT = 353 << 20      # make-images.sh: the NTFS partition starts at 353 MiB


def damage_mft_record(data: bytearray, how: str) -> None:
    """Damage the MFT record of /dir1/many-150.txt, found by its signature `FILE` (1 KiB records) and the name
    in UTF-16. `length`: its first attribute (offset: the 16-bit value at 0x14) gets a 32-bit length (at the
    attribute's offset 4) running far past the record; `garbage`: everything after the 0x30-byte header is
    overwritten with a byte pattern; `fixup`: the last two bytes of its first sector no longer hold the update
    sequence number (NTFS's torn-write check)."""
    name = "many-150.txt".encode("utf-16-le")
    hits = [m.start() for m in re.finditer(re.escape(name), data[NTFS_AT:NTFS_AT + (32 << 20)])]
    recs = sorted({NTFS_AT + (h // 1024) * 1024 for h in hits
                   if data[NTFS_AT + (h // 1024) * 1024:NTFS_AT + (h // 1024) * 1024 + 4] == b"FILE"})
    assert len(recs) == 1, recs
    rec = recs[0]
    if how == "length":
        first_attr = int.from_bytes(data[rec + 0x14:rec + 0x16], "little")
        assert 0x30 <= first_attr < 0x100
        data[rec + first_attr + 4:rec + first_attr + 8] = (0x00FFFFF0).to_bytes(4, "little")
    elif how == "garbage":
        data[rec + 0x30:rec + 0x400] = bytes((i * 7 + 3) & 0xFF for i in range(0x400 - 0x30))
    else:
        data[rec + 0x1FE:rec + 0x200] = bytes(x ^ 0xFF for x in data[rec + 0x1FE:rec + 0x200])


@pytest.mark.parametrize("how", ["length", "garbage", "fixup"])
def test_other_files_survive_a_damaged_mft_record(cdexp, multi_fs, copy_of, tmp_path, how):
    """evidence-handling.md "Parser faults": a malformed MFT record is skipped instead of aborting the index.
    Every other file still reads with its manifest hash; the damaged one, if read at all, reads as written."""
    img = copy_of(multi_fs, "mft.img")
    data = bytearray(img.read_bytes())
    damage_mft_record(data, how)
    img.write_bytes(bytes(data))
    r = cdexp("index", "-v", "2", img)
    assert r.returncode == 0, r
    out = tmp_path / "out"
    cdexp("cp", "-v", "2", "-o", out, "-r", img, "/")
    for p, sha in MANIFEST["files"].items():
        if p == "/dir1/many-150.txt":
            continue
        f = out / p.lstrip("/")
        assert f.is_file() and hashlib.sha256(f.read_bytes()).hexdigest() == sha, p
    broken = out / "dir1" / "many-150.txt"
    if broken.exists():
        assert broken.read_bytes() == b"file 150\n"


@pytest.mark.parametrize("how", ["length", "garbage", "fixup"])
def test_a_malformed_mft_record_is_counted(cdexp, multi_fs, copy_of, how):
    """cli.md "The index", NTFS details: "Malformed MFT records are skipped and counted. The build prints
    `warning: N MFT records could not be parsed (segments ...)` instead of failing" (`corrupt_records` in the
    index metadata: evidence-handling.md "Parser faults", "Watch the orphan and corrupt-record counts")."""
    img = copy_of(multi_fs, "mft.img")
    data = bytearray(img.read_bytes())
    damage_mft_record(data, how)
    img.write_bytes(bytes(data))
    r = cdexp("index", "-v", "2", img)
    assert r.returncode == 0, r
    meta = json.loads(r.out)
    assert int(meta["corrupt_records"]) >= 1, meta
    assert "could not be parsed" in r.err, r.err


def test_check_archive_finds_a_changed_member(cdexp, tmp_path):
    """cli.md "check-archive": every member is checked against the CRC-32 stored for it; the command exits with
    status 1 when any member is `bad`; `--json`/`--csv` rows have status, path, ... A byte of one stored
    member's data is changed in a zip made here."""
    z = b.make_zip(tmp_path / "a.zip", {"good.txt": b"good data " * 50, "bad.txt": b"BADMEMBER " * 50})
    clean = cdexp("check-archive", z)
    assert clean.returncode == 0, clean
    data = bytearray(z.read_bytes())
    at = data.find(b"BADMEMBER")
    data[at + 3] ^= 0x20
    damaged = tmp_path / "damaged.zip"
    damaged.write_bytes(bytes(data))
    r = cdexp("check-archive", "--csv", damaged)
    assert r.returncode == 1, r
    rows = {row["path"]: row for row in __import__("csv").DictReader(__import__("io").StringIO(r.out))}
    assert rows["/bad.txt"]["status"] == "bad", rows
    assert rows["/good.txt"]["status"] == "ok", rows


def test_check_archive_warns_on_a_local_header_that_differs(cdexp, tmp_path):
    """cli.md "check-archive": zip compares each member's local header with its central directory entry; a name
    that differs is a `warning` (the documented example renames a member in its local header only)."""
    z = b.make_zip(tmp_path / "a.zip", {"readme.txt": b"hello\n", "other.txt": b"x\n"})
    data = bytearray(z.read_bytes())
    lh = data.find(b"PK\x03\x04")
    assert data[lh + 30:lh + 40] == b"readme.txt"
    data[lh + 30:lh + 40] = b"README.TXT"
    t = tmp_path / "tampered.zip"
    t.write_bytes(bytes(data))
    r = cdexp("check-archive", t)
    assert "[warning] /readme.txt" in r.out, r
    assert "README.TXT" in r.out


def damaged_gzips(tmp_path):
    payload = bytes(range(256)) * 400
    good = gzip.compress(payload, mtime=0)
    out = {}
    for name, at in (("trailer", -6), ("body", len(good) // 2)):
        d = bytearray(good)
        d[at] ^= 0x01
        p = tmp_path / f"{name}.bin.gz"
        p.write_bytes(bytes(d))
        out[name] = p
    g = tmp_path / "good.bin.gz"
    g.write_bytes(good)
    return g, out, payload


@pytest.mark.parametrize("where", ["trailer", "body"])
def test_a_damaged_gzip_stream_is_reported_bad(cdexp, tmp_path, where):
    """cli.md "check-archive": a gzip stream is checked by its own checks as it is decompressed (gzip's CRC-32
    and size), its row `bad`, and the command exits with status 1 when any member is `bad`; problems met while
    listing are `bad` rows for `(archive)`. One bit of a gzip file made here is changed, in the CRC-32 of its
    trailer or in its compressed body."""
    good, bad, _ = damaged_gzips(tmp_path)
    assert cdexp("check-archive", good).returncode == 0
    r = cdexp("check-archive", "--csv", bad[where])
    assert r.returncode == 1, r
    assert "bad" in r.out, r


@pytest.mark.parametrize("where", ["trailer", "body"])
def test_a_damaged_gzip_stream_is_not_read_as_other_data(cdexp, tmp_path, where):
    """cli.md "Archives": an archive's own numbers are checked; a damaged stream is not listed or read as if
    whole: `cat` of its file gives an error, not bytes, and no traceback."""
    good, bad, payload = damaged_gzips(tmp_path)
    ok = cdexp("cat", good, "/good.bin")
    assert ok.returncode == 0 and ok.stdout == payload, ok
    r = cdexp("cat", bad[where], f"/{where}.bin")
    assert r.returncode != 0 and r.stdout == b"", r
    assert "Traceback" not in r.err


def test_a_truncated_image_is_not_read_as_other_data(cdexp, multi_fs, copy_of, tmp_path):
    """evidence-handling.md "Hostile evidence" and cli.md "cp" (Errors): the multi-fs image cut in the middle of
    the XFS volume. ext4 lies wholly before the cut and still reads; on XFS, a file whose data is past the cut
    is an error, never other bytes."""
    img = copy_of(multi_fs, "cut.img")
    import os
    os.truncate(img, (33 << 20) + (40 << 20))
    out0 = tmp_path / "o0"
    r0 = cdexp("cp", "-v", "0", "-o", out0, "-r", img, "/")
    assert r0.returncode == 0, r0
    out1 = tmp_path / "o1"
    r1 = cdexp("cp", "-v", "1", "-o", out1, "-r", img, "/")
    assert r1.returncode in (0, 1), r1
    assert "Traceback" not in r1.err
    for d in (out0, out1):
        man = d / "cdexp-manifest.csv"
        if not man.exists():
            continue
        import csv
        with open(man, newline="", encoding="utf-8") as f:
            found = list(csv.DictReader(f))
        for row in found:
            if row["path"] in MANIFEST["files"]:
                assert row["sha256"] == MANIFEST["files"][row["path"]], row
                assert hashlib.sha256(Path(row["output"]).read_bytes()).hexdigest() == row["sha256"]


def test_a_crafted_name_cannot_reach_the_terminal(cdexp, tmp_path):
    """cli.md "Output conventions" and evidence-handling.md "Hostile evidence": names from the disk are never
    printed raw: a control character is shown as an escape (ESC as the four characters `\\x1b`); U+202E is always
    escaped."""
    name = "evil\x1b[31mRED\x1b[0m‮.txt"
    z = b.make_zip(tmp_path / "evil.zip", {name: b"x"})
    for cmd in (("ls", z, "/"), ("find", z, "*"), ("tree", z, "/")):
        r = cdexp(*cmd)
        assert r.returncode == 0, r
        assert b"\x1b" not in r.stdout and b"\x1b" not in r.stderr
        assert "‮" not in r.out
        assert "\\x1b[31mRED" in r.out, r.out
        assert "\\u202e" in r.out.lower()
