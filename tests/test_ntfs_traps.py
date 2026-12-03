"""NTFS traps: reparse points, Interix symlinks, POSIX names, case twins, >1,024 hard links.

tests/fixtures/ntfs-traps.img.gz is built by tests/fixtures/make-ntfs-traps.sh (ntfs-3g), which can
create what Windows refuses to: case twins, Win32-illegal characters, more than 1,024 names per file.
Windows-created traps (symlinks, junctions, WOF, $I30 tricks, Storage Spaces) are verified against
real disks by tests/azure/verify_ntfs_traps.py.
"""

import gzip
import hashlib
import json
import struct
from pathlib import Path

import pytest

from cdexp import cli, mftfast
import fixturecopy

FIX = Path(__file__).parent / "fixtures"
MANIFEST = json.loads((FIX / "ntfs-traps.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def image(tmp_path_factory):
    path = tmp_path_factory.mktemp("traps") / "ntfs-traps.img"
    with gzip.open(FIX / "ntfs-traps.img.gz") as src, open(path, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    return path


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")


def run(capsys, *argv):
    cli.main(list(argv))
    return capsys.readouterr()


def _reparse(tag, target, symlink=True, relative=False):
    name = target.encode("utf-16-le")
    sub = ("\\??\\" + target).encode("utf-16-le") if not relative else name
    header = struct.pack("<HHHH", 0, len(sub), len(sub), len(name))
    flags = struct.pack("<I", 1 if relative else 0) if symlink else b""
    data = header + flags + sub + name
    return struct.pack("<IHH", tag, len(data), 0) + data


def test_reparse_symlink_and_junction_targets():
    assert mftfast.parse_reparse(_reparse(0xA000000C, "C:\\target.txt")) == (0xA000000C, "C:\\target.txt")
    assert mftfast.parse_reparse(_reparse(0xA000000C, "rel.txt", relative=True)) == (0xA000000C, "rel.txt")
    assert mftfast.parse_reparse(_reparse(0xA0000003, "C:\\dir", symlink=False)) == (0xA0000003, "C:\\dir")
    tag, link = mftfast.parse_reparse(struct.pack("<IHH", 0x80000017, 16, 0) + bytes(16))
    assert tag == 0x80000017 and link is None


def test_malformed_reparse_does_not_raise():
    for blob in (struct.pack("<IHH", 0xA000000C, 200, 0) + b"\x01" * 8, struct.pack("<IHH", 0xA0000003, 4, 0) + b"ab"):
        tag, link = mftfast.parse_reparse(blob)
        assert tag in (0xA000000C, 0xA0000003)


def test_every_file_hash_matches(env, image, capsys):
    import argparse

    from cdexp import files

    session = cli.Session(argparse.Namespace(disk=str(image), volume="auto", rebuild=False))
    for path, digest in MANIFEST["files"].items():
        entry, ads, attr = session.entry_and_stream(path)
        data = b"".join(files.stream(session.volume, session.disk, entry))
        assert hashlib.sha256(data).hexdigest() == digest, path
    session.close()


def test_case_twins_resolve_exactly(env, image, capsys):
    listing = run(capsys, "ls", str(image), "/case").out.split()
    assert sorted(listing) == ["A.TXT", "A.txt", "a.txt"]
    assert run(capsys, "cat", str(image), "/case/a.txt").out == "lower"
    assert run(capsys, "cat", str(image), "/case/A.TXT").out == "UPPER"
    assert run(capsys, "cat", str(image), "/case/A.txt").out == "Mixed"


def test_ambiguous_case_insensitive_lookup_warns(env, image, capsys):
    out = run(capsys, "cat", str(image), "/case/a.TXT")
    assert "share this path" in out.err


def test_interix_symlinks_are_links(env, image, capsys):
    out = run(capsys, "ls", str(image), "/links", "-l").out
    for name, target in (("loop1", "loop2"), ("loop2", "loop1"), ("dangling", "/nowhere"), ("sym-rel", "target.txt")):
        assert any(line.startswith("l") and f"{name} -> {target}" in line for line in out.splitlines()), name


def test_more_than_1024_hard_links(env, image, capsys):
    assert MANIFEST["hardlinks_created"] > 1023  # ntfs-3g exceeds Windows' cap
    out = run(capsys, "stat", str(image), "/hard/base.txt").out
    assert f"{MANIFEST['hardlinks_created'] + 1} names" in out


def test_stream_syntax(env, image, capsys):
    assert run(capsys, "cat", str(image), "/names/plain.txt:s1").out == "the stream"
    assert run(capsys, "cat", str(image), "/names/plain.txt:s1:$DATA").out == "the stream"
    assert run(capsys, "cat", str(image), "/names/plain.txt::$DATA").out == "main"
    # A stream whose own name contains a colon (possible on ntfs-3g volumes).
    assert run(capsys, "cat", str(image), "/names/a:b:realstream").out == "stream on a:b"


def test_raw_index_allocation_is_readable(env, image, capsysbinary):
    import argparse

    session = cli.Session(argparse.Namespace(disk=str(image), volume="auto", rebuild=False))
    entry, stream, attr = session.entry_and_stream("/hard:$I30:$INDEX_ALLOCATION")
    assert attr == 0xA0 and stream == "$I30"
    session.close()
    cli.main(["cat", str(image), "/hard:$I30:$INDEX_ALLOCATION"])
    assert capsysbinary.readouterr().out[:4] == b"INDX"  # raw index buffers, e.g. for INDX slack carving


def test_interix_symlinks_are_exported_as_their_stored_bytes(env, image, capsys, tmp_path):
    """An Interix link is a system file whose data is the link: cp -r copies those bytes (never the target), so
    a planted link cannot hide data from an export, and the manifest says what it is."""
    import csv

    out = tmp_path / "out"
    run(capsys, "cp", str(image), "/links", "-r", "-o", str(out))
    with open(out / "cdexp-manifest.csv", newline="", encoding="utf-8") as written:
        rows = {r["path"]: r for r in csv.DictReader(written)}
    for name, target in (("loop1", "loop2"), ("loop2", "loop1"), ("dangling", "/nowhere"), ("sym-rel", "target.txt")):
        row = rows[f"/links/{name}"]
        data = Path(row["output"]).read_bytes()
        assert data == b"IntxLNK\x01" + target.encode("utf-16-le"), name
        assert row["sha256"] == hashlib.sha256(data).hexdigest()
        assert f"Interix symlink (to '{target}')" in row["notes"], name
