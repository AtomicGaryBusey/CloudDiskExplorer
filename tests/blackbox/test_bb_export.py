"""Export and its manifest (requirements export-1, export-3, export-4 in part; cli.md "cp", "The manifest";
docs/forensics/evidence-handling.md "Hashes and the manifest", "Hostile evidence").
"""

import csv
import hashlib
import json
import os
import stat
import sys
from pathlib import Path

import pytest

import bb_builders as b
from conftest import FIXTURES

MANIFEST = json.loads((FIXTURES / "manifest.json").read_text(encoding="utf-8"))
COLUMNS = ["source", "volume", "path", "size", "md5", "sha1", "sha256", "deleted", "btime", "mtime", "ctime",
           "atime", "extracted_at", "output", "ref", "command", "notes", "tool_version", "sha384", "clusters",
           "clusters_in_use", "not_whole"]


def rows(out_dir):
    with open(out_dir / "cdexp-manifest.csv", newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def header(out_dir):
    with open(out_dir / "cdexp-manifest.csv", newline="", encoding="utf-8") as f:
        return next(csv.reader(f))


@pytest.mark.parametrize("label", ["0", "1", "2"])
def test_manifest_hashes_are_those_of_the_bytes_written(cdexp, multi_fs, tmp_path, label):
    """export-1: "the SHA-256 in the manifest is that of the bytes written, at the file's size". cli.md "The
    manifest": `size` is the bytes written, `md5`/`sha1`/`sha256` their hashes, `output` the absolute path of the
    output file, `command` `cp`, `deleted` 0 or 1. Each output file is re-read and hashed here."""
    out = tmp_path / "out"
    r = cdexp("cp", "-v", label, "-o", out, "-r", multi_fs, "/")
    assert r.returncode == 0, r
    assert header(out) == COLUMNS
    rs = rows(out)
    assert rs
    for row in rs:
        p = row["output"]
        assert os.path.isabs(p), p
        data = Path(p).read_bytes()
        assert int(row["size"]) == len(data), row
        assert row["md5"] == hashlib.md5(data).hexdigest(), row
        assert row["sha1"] == hashlib.sha1(data).hexdigest(), row
        assert row["sha256"] == hashlib.sha256(data).hexdigest(), row
        assert row["sha384"] == hashlib.sha384(data).hexdigest(), row
        assert row["volume"] == label and row["command"] == "cp" and row["deleted"] in ("0", "1")
        assert row["source"].endswith("multi-fs.img")
        if row["path"] in MANIFEST["files"]:
            assert row["sha256"] == MANIFEST["files"][row["path"]]
    assert set(MANIFEST["files"]) <= {r_["path"] for r_ in rs}


def test_stream_is_exported_beside_its_file(cdexp, multi_fs, tmp_path):
    """cli.md "cp": every alternate data stream of a copied file is copied too, next to its file as
    `NAME[STREAM]`, its manifest path `PATH:STREAM`; `--no-streams` copies the main contents only."""
    out = tmp_path / "out"
    r = cdexp("cp", "-v", "2", "-o", out, multi_fs, "/known.txt")
    assert r.returncode == 0, r
    assert (out / "known.txt[Zone.Identifier]").read_bytes() == b"[ZoneTransfer]\r\nZoneId=3\r\n"
    assert {r_["path"] for r_ in rows(out)} == {"/known.txt", "/known.txt:Zone.Identifier"}
    out2 = tmp_path / "out2"
    r2 = cdexp("cp", "-v", "2", "--no-streams", "-o", out2, multi_fs, "/known.txt")
    assert r2.returncode == 0, r2
    assert not (out2 / "known.txt[Zone.Identifier]").exists()
    assert [r_["path"] for r_ in rows(out2)] == ["/known.txt"]


def test_deleted_entry_exported_only_when_named(cdexp, multi_fs, tmp_path):
    """export-3: "named: exported; a recursive copy without the flag leaves it out". cli.md "cp": --deleted
    controls deleted entries a recursive copy finds; an entry named explicitly is copied without it. The
    manifest's `deleted` is 1 for it."""
    deleted = MANIFEST["deleted"]
    rec = tmp_path / "rec"
    r = cdexp("cp", "-v", "2", "-o", rec, "-r", multi_fs, "/")
    assert r.returncode == 0, r
    assert deleted not in {r_["path"] for r_ in rows(rec)}
    assert not (rec / deleted.lstrip("/")).exists()

    named = tmp_path / "named"
    r = cdexp("cp", "-v", "2", "-o", named, multi_fs, deleted)
    assert r.returncode == 0, r
    rs = [r_ for r_ in rows(named) if r_["path"] == deleted]
    assert len(rs) == 1 and rs[0]["deleted"] == "1", rows(named)
    assert os.path.exists(rs[0]["output"])

    flag = tmp_path / "flag"
    r = cdexp("cp", "-v", "2", "-o", flag, "-r", "--deleted", multi_fs, "/")
    assert r.returncode == 0, r
    assert [r_["deleted"] for r_ in rows(flag) if r_["path"] == deleted] == ["1"]


def test_no_overwriting_and_manifest_appended(cdexp, multi_fs, tmp_path):
    """cli.md "cp": never overwrites a file; if the destination exists the new file gets a suffix before the
    first `.` (` (ref N)` for an entry with a number); later runs into the same directory append to the manifest
    (one header). evidence-handling.md: "Output files are opened with exclusive creation"."""
    out = tmp_path / "out"
    first = cdexp("cp", "-v", "0", "-o", out, multi_fs, "/known.txt")
    assert first.returncode == 0, first
    (out / "known.txt").chmod(0o600)
    original = (out / "known.txt").read_bytes()
    second = cdexp("cp", "-v", "0", "-o", out, multi_fs, "/known.txt")
    assert second.returncode == 0, second
    assert (out / "known.txt").read_bytes() == original
    rs = rows(out)
    assert len(rs) == 2
    assert rs[0]["output"] != rs[1]["output"]
    assert os.path.basename(rs[1]["output"]).startswith("known (ref ")
    assert Path(rs[1]["output"]).read_bytes() == original
    text = (out / "cdexp-manifest.csv").read_text(encoding="utf-8")
    assert text.count("source,volume,path") == 1


def test_a_missing_path_is_an_error(cdexp, multi_fs, tmp_path):
    """cli.md "Exit status": `not found: PATH`, status 1."""
    r = cdexp("cp", "-v", "0", "-o", tmp_path / "out", multi_fs, "/known.txt", "/no-such-file")
    assert r.returncode == 1 and "not found" in r.err, r


def test_a_short_read_is_an_error_and_leaves_no_partial_file(cdexp, multi_fs, copy_of, tmp_path):
    """cli.md "cp" (Errors): a read that ends before the file's size (the image is cut short) is an error,
    `short read: only N of SIZE bytes could be read`; a copy that fails part way is deleted ("the partial copy was
    removed"), so no file is left at the name; the failed file has a manifest row whose notes begin NOT EXPORTED,
    with no size, hashes or output (the documented behaviour from 2026-12-02: before, it had no row, and this test
    asserted that; amended by the developers when the requirement changed, see README "Amendments"); with any
    failure, `warning: N file(s) failed` and status 1. The image copy is cut 100,000 bytes into /random-1M.bin's data on the ext4 volume,
    found here by searching for the file's first bytes (regenerated from make-images.sh's seed)."""
    from test_bb_listing import random_1m
    img = copy_of(multi_fs, "cut.img")
    head = random_1m()[:4096]
    with open(img, "rb") as f:
        f.seek(1 << 20)
        ext = f.read(32 << 20)
    at = ext.find(head)
    assert at > 0
    cut = (1 << 20) + at + 100_000
    os.truncate(img, cut)
    out = tmp_path / "out"
    r = cdexp("cp", "-v", "0", "-o", out, img, "/random-1M.bin", "/known.txt")
    assert r.returncode == 1, r
    assert "short read" in r.err and "random-1M.bin" in r.err, r
    assert "failed" in r.err
    assert not (out / "random-1M.bin").exists()
    got = rows(out)
    (failed,) = [r_ for r_ in got if r_["path"] == "/random-1M.bin"]
    assert failed["notes"].startswith("NOT EXPORTED:") and "short read" in failed["notes"]
    assert failed["sha256"] == failed["size"] == failed["output"] == ""
    for r_ in got:
        if r_ is not failed:
            assert r_["sha256"] == MANIFEST["files"][r_["path"]]


@pytest.mark.skipif(sys.platform == "win32", reason="modes are POSIX")
def test_exported_files_are_private(cdexp, multi_fs, tmp_path):
    """cli.md "cp" (Permissions) and "Files, keys and caches": output files 0600, directories 0700; the folder
    exported into keeps its own mode."""
    out = tmp_path / "out"
    out.mkdir(mode=0o755)
    out.chmod(0o755)
    r = cdexp("cp", "-v", "0", "-o", out, "-r", multi_fs, "/dir1")
    assert r.returncode == 0, r
    assert stat.S_IMODE(out.stat().st_mode) == 0o755
    for p in out.rglob("*"):
        mode = stat.S_IMODE(p.stat().st_mode)
        assert mode == (0o700 if p.is_dir() else 0o600), (p, oct(mode))


def test_a_planted_symlink_does_not_lead_outside(cdexp, multi_fs, tmp_path):
    """cli.md "cp" (Safe paths): cdexp refuses to write anywhere outside OUTPUT, including through a symbolic
    link planted in it. Where Windows refuses to make a symbolic link (no Developer Mode), the link is a junction,
    which leads elsewhere the same way and needs no privilege (the test skipped on all of Windows before
    2026-12-03)."""
    out = tmp_path / "out"
    elsewhere = tmp_path / "elsewhere"
    out.mkdir()
    elsewhere.mkdir()
    try:
        os.symlink(elsewhere, out / "dir1", target_is_directory=True)
    except OSError as exc:
        if getattr(exc, "winerror", None) != 1314:
            raise
        import _winapi

        _winapi.CreateJunction(str(elsewhere), str(out / "dir1"))
    cdexp("cp", "-v", "0", "-o", out, "-r", multi_fs, "/dir1")
    assert list(elsewhere.iterdir()) == []


def test_unsafe_member_names_are_made_safe(cdexp, tmp_path):
    """export-4 (the part every platform has) and cli.md "cp" (Safe paths): control characters become `_`;
    the manifest keeps the original path. cli.md "Archives": a `..` component is shown as `\\x2E\\x2E` and never
    climbs out of the tree. Files are made here in a zip."""
    z = b.make_zip(tmp_path / "names.zip", {"ctl\x01name.txt": b"control\n", "../escape.txt": b"escape\n",
                                            "ok/plain.txt": b"plain\n"})
    out = tmp_path / "out"
    r = cdexp("cp", "-o", out, "-r", z, "/")
    assert r.returncode == 0, r
    for p in out.rglob("*"):
        assert out in p.resolve().parents or p.resolve() == out.resolve()
        assert "\x01" not in p.name
    assert not (tmp_path / "escape.txt").exists()
    rs = {r_["path"]: r_ for r_ in rows(out)}
    ctl = [p for p in rs if "ctl" in p]
    assert ctl == ["/ctl\x01name.txt"], list(rs)
    assert os.path.basename(rs[ctl[0]]["output"]) == "ctl_name.txt"
    assert Path(rs[ctl[0]]["output"]).read_bytes() == b"control\n"
    assert Path(rs["/ok/plain.txt"]["output"]).read_bytes() == b"plain\n"
    esc = [r_ for p, r_ in rs.items() if "escape" in p]
    assert len(esc) == 1 and Path(esc[0]["output"]).read_bytes() == b"escape\n"


def test_collect_dry_run_selects_by_pattern(cdexp, tmp_path):
    """cli.md "collect": --dry-run prints the matching paths and copies nothing; on an archive (no default
    targets) without -t it stops with `no default targets for FS; pass -t`; an unknown -t stops with
    `unknown target 'NAME'; available: ...`."""
    z = b.make_zip(tmp_path / "a.zip", {"etc/passwd": b"root:x:0:0::/root:/bin/sh\n"})
    r = cdexp("collect", "--dry-run", z)
    assert r.returncode == 1 and "no default targets" in r.err, r
    u = cdexp("collect", "--dry-run", "-t", "no-such-target", z)
    assert u.returncode == 1 and "unknown target 'no-such-target'" in u.err, u
    d = cdexp("collect", "--dry-run", "-t", "linux", z)
    assert d.returncode == 0, d
    assert "/etc/passwd" in d.out
