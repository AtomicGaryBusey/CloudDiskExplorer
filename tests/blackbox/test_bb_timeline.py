"""Timelines as Sleuth Kit bodyfiles (requirements timeline-1, timeline-2; cli.md "timeline").

cli.md: each line is `MD5|NAME|INODE|MODE|UID|GID|SIZE|ATIME|MTIME|CTIME|CRTIME`; in NAME `%` is written as
`%25` and `|` as `%7C`; deleted entries end with ` (deleted)`; for NTFS entries with $FILE_NAME times a second
line follows with ` ($FILE_NAME)` added to the name and all four times from $FILE_NAME.
"""

import json
import shutil
from datetime import datetime
import subprocess
from urllib.parse import unquote

import pytest

import bb_builders as b
from conftest import FIXTURES

META = json.loads((FIXTURES / "ntfs-meta.json").read_text(encoding="utf-8-sig"))
MANIFEST = json.loads((FIXTURES / "manifest.json").read_text(encoding="utf-8"))


def parse(text):
    out = []
    for ln in text.splitlines():
        f = ln.split("|")
        out.append(f)
    return out


def by_name(lines):
    return {unquote(f[1]): f for f in lines}


TIMECHECK = json.loads((FIXTURES / "timecheck.json").read_text(encoding="utf-8-sig"))


@pytest.fixture(scope="module")
def timecheck(tmp_path_factory):
    from conftest import unpack
    return unpack(FIXTURES / "timecheck.vhd.gz", tmp_path_factory.mktemp("tc") / "timecheck.vhd")


def test_every_file_name_time_is_in_the_timeline(cdexp, timecheck):
    """timeline-1: "the stomped file's $FILE_NAME line has its own times". In timecheck.vhd Windows set
    api-stomped.txt's creation and last-write times to 2015-06-01T10:00:00Z through the API (tests/azure/
    seed-timecheck.ps1; timecheck.json records them). SetFileTime changes $STANDARD_INFORMATION only, so the
    $FILE_NAME line keeps the times of the file's creation on the day the volume was made, 2026-10-12 (the day
    timecheck.json's unstomped files were created)."""
    stomped = int(datetime.fromisoformat(TIMECHECK["api-stomped.txt"]["created"].replace("Z", "+00:00")
                                         [:19] + "+00:00").timestamp())
    made = datetime.fromisoformat(TIMECHECK["normal.txt"]["created"][:10] + "T00:00:00+00:00").timestamp()
    r = cdexp("timeline", timecheck)
    assert r.returncode == 0, r
    lines = by_name(parse(r.out))
    si_line = [f for n, f in lines.items() if n.endswith("/api-stomped.txt")]
    fn_line = [f for n, f in lines.items() if n.endswith("/api-stomped.txt ($FILE_NAME)")]
    assert len(si_line) == 1 and len(fn_line) == 1, sorted(lines)
    _, mtime, _, crtime = (int(float(x)) for x in si_line[0][7:11])
    assert crtime == stomped and mtime == stomped
    fn = [int(float(x)) for x in fn_line[0][7:11]]
    assert all(made <= t < made + 86400 for t in fn), fn_line


def test_si_times_of_a_stomped_file(cdexp, ntfs_meta):
    """cli.md "timeline": the $STANDARD_INFORMATION line has the times ntfs-meta.json records for /stomped.txt
    (created, modified and accessed set to 1262347200 by make-ntfs-meta.sh), and a ($FILE_NAME) line follows.
    (ntfs-3g also writes the times it is given into $FILE_NAME, so here the second line proves nothing about
    $FILE_NAME's own times; see the test above.)"""
    si = META["stomped"]["/stomped.txt"]["si_unix"]
    lines = by_name(parse(cdexp("timeline", ntfs_meta).out))
    atime, mtime, ctime, crtime = (int(float(x)) for x in lines["/stomped.txt"][7:11])
    assert (atime, mtime, crtime) == (si, si, si)
    assert ctime > si
    assert "/stomped.txt ($FILE_NAME)" in lines


def test_fractions(cdexp, ntfs_meta):
    """cli.md "timeline": without --fractions, whole seconds; with it, fractions where a time has them."""
    whole = parse(cdexp("timeline", ntfs_meta).out)
    assert all("." not in t for f in whole for t in f[7:11])
    frac = parse(cdexp("timeline", "--fractions", ntfs_meta).out)
    assert any("." in t for f in frac for t in f[7:11])
    st = by_name(frac)["/stomped.txt"]
    assert st[10] in ("1262347200", "1262347200.0")       # whole seconds stay whole


def test_names_do_not_break_the_fields(cdexp, tmp_path):
    """timeline-2: "11 fields per line; mactime prints the names unchanged". The names, made here in a zip,
    hold `|`, `%`, `%7C` and a space; each line splits into 11 fields, and the NAME decodes back to the path."""
    names = ["pipe|name.txt", "per%cent.txt", "already%7Cencoded.txt", "sp ace.txt", "a|b%c/inner|x.txt"]
    z = b.make_zip(tmp_path / "t.zip", {n: n.encode() for n in names})
    body = tmp_path / "t.body"
    r = cdexp("timeline", "-o", body, z)
    assert r.returncode == 0, r
    lines = parse(body.read_text(encoding="utf-8"))
    assert lines and all(len(f) == 11 for f in lines), [f for f in lines if len(f) != 11]
    decoded = {unquote(f[1]) for f in lines}
    for n in names:
        assert "/" + n in decoded, decoded
    for f in lines:
        assert f[0] == "0" and f[4] == "0" and f[5] == "0"
        assert f[3] in ("d/drwxr-xr-x", "r/rrwxr-xr-x", "l/lrwxrwxrwx", "-/----------")
    files = {unquote(f[1]): f for f in lines}
    assert files["/pipe|name.txt"][6] == str(len(b"pipe|name.txt"))
    assert files["/pipe|name.txt"][3] == "r/rrwxr-xr-x"
    assert files["/a|b%c"][3] == "d/drwxr-xr-x"
    if shutil.which("mactime"):
        mt = subprocess.run(["mactime", "-b", str(body), "-d", "-z", "UTC"], capture_output=True, text=True)
        assert mt.returncode == 0, mt.stderr
        for n in names:
            assert "/" + n in mt.stdout, (n, mt.stdout)


def test_ntfs_deleted_entries_marked_and_left_out(cdexp, multi_fs):
    """cli.md "timeline": deleted entries end with ` (deleted)`; `--no-deleted` leaves them out. Every file of
    the volume (manifest.json) is in the bodyfile, with its size."""
    lines = by_name(parse(cdexp("timeline", "-v", "2", multi_fs).out))
    assert MANIFEST["deleted"] + " (deleted)" in lines
    for p in MANIFEST["files"]:
        assert p in lines, p
    assert lines["/random-1M.bin"][6] == str(1024 * 1024 + 17)
    nd = by_name(parse(cdexp("timeline", "-v", "2", "--no-deleted", multi_fs).out))
    assert MANIFEST["deleted"] + " (deleted)" not in nd and "/random-1M.bin" in nd


@pytest.mark.parametrize("label", ["0", "1"])
def test_ext_and_xfs_timelines_list_every_file(cdexp, multi_fs, label):
    """cli.md "timeline": a bodyfile of every indexed entry; `INODE` is the inode number; no `($FILE_NAME)`
    lines outside NTFS."""
    lines = by_name(parse(cdexp("timeline", "-v", label, multi_fs).out))
    for p in MANIFEST["files"]:
        assert p in lines, p
        assert int(lines[p][2]) > 0
    assert not any(n.endswith("($FILE_NAME)") for n in lines)
