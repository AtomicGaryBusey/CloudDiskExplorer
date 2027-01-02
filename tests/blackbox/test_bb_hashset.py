"""Hash-set matching (requirements hashset-1 to hashset-4; cli.md "hashset").

The sets are built here from hashes computed here, of the NTFS volume's files as make-images.sh wrote them
(their SHA-256 checked against manifest.json first): an md5sum list, a hashdeep file, and a SQLite database in
NIST's RDS v3 layout (a FILE table with sha256, sha1, md5, ..., file_name, its primary key starting with sha256).
"""

import csv
import hashlib
import io
import json
import sqlite3

import pytest

from conftest import COMMAND, FIXTURES

MANIFEST = json.loads((FIXTURES / "manifest.json").read_text(encoding="utf-8"))
VOL = "2"
A, B, C, D, E = ("/known.txt", "/dir1/dir2/nested.txt", "/random-1M.bin", "/dir1/many-5.txt", "/dir1/many-7.txt")


@pytest.fixture(scope="module")
def hashes(tmp_path_factory, multi_fs):
    """MD5, SHA-1, SHA-256 and size of every file of the volume, from the bytes `cp` wrote, each checked
    against manifest.json's SHA-256."""
    import os
    import subprocess
    home = tmp_path_factory.mktemp("hash-src")
    env = dict(os.environ, CDEXP_CONFIG=str(home / "c"), CDEXP_CACHE=str(home / "k"))
    out = home / "out"
    subprocess.run([*COMMAND, "cp", "-v", VOL, "-o", str(out), "-r", "--no-streams",
                    str(multi_fs), "/"], env=env, check=True, capture_output=True)
    res = {}
    for path, sha in MANIFEST["files"].items():
        data = (out / path.lstrip("/")).read_bytes()
        assert hashlib.sha256(data).hexdigest() == sha
        res[path] = {"md5": hashlib.md5(data).hexdigest(), "sha1": hashlib.sha1(data).hexdigest(),
                     "sha256": sha, "size": len(data)}
    return res


def run_hashset(cdexp, disk, *args):
    r = cdexp("hashset", "-v", VOL, "--format", "csv", *args, disk)
    rows = list(csv.DictReader(io.StringIO(r.out))) if r.out.strip() else []
    return r, rows


def nsrl_db(path, rows):
    c = sqlite3.connect(path)
    c.execute("CREATE TABLE FILE (sha256 VARCHAR NOT NULL, sha1 VARCHAR NOT NULL, md5 VARCHAR NOT NULL, "
              "crc32 VARCHAR NOT NULL, file_name VARCHAR NOT NULL, file_size INTEGER NOT NULL, "
              "package_id INTEGER NOT NULL, PRIMARY KEY (sha256, package_id, file_name))")
    c.executemany("INSERT INTO FILE VALUES (?, ?, ?, ?, ?, ?, ?)", rows)
    c.commit()
    c.close()
    return path


@pytest.fixture
def sets(tmp_path, hashes):
    h = hashes
    bad = tmp_path / "bad.md5"           # md5sum: A, and E by SHA-256 (sha256sum form)
    bad.write_text(f"# known bad\n{h[A]['md5']}  evil-a.txt\n{h[E]['sha256'].upper()}  evil-e.txt\n", encoding="utf-8")
    good_csv = tmp_path / "good.hashdeep"   # hashdeep: B and E
    good_csv.write_text("%%%% HASHDEEP-1.0\n%%%% size,md5,sha256,filename\n## made by hand\n"
                        f"{h[B]['size']},{h[B]['md5']},{h[B]['sha256']},good-b.txt\n"
                        f"{h[E]['size']},{h[E]['md5']},{h[E]['sha256']},good-e.txt\n", encoding="utf-8")
    # NSRL RDS v3 shape: C by its SHA-256; a row whose MD5 is D's but whose SHA-256 is not (hashset-3).
    fake_sha = hashlib.sha256(b"not on the disk").hexdigest().upper()
    db = nsrl_db(tmp_path / "RDS_ios.db", [
        (h[C]["sha256"].upper(), h[C]["sha1"].upper(), h[C]["md5"].upper(), "00000000", "random-c.bin",
         h[C]["size"], 1),
        (fake_sha, hashlib.sha1(b"x").hexdigest().upper(), h[D]["md5"].upper(), "00000000", "collide-d.txt", 8, 2),
    ])
    return {"bad": bad, "good_csv": good_csv, "nsrl": db}


def test_each_form_matches_only_the_files_in_it(cdexp, multi_fs, sets):
    """hashset-1: "exactly the three files placed in sets are matched, each with the right verdict, set and hash
    kind; no other file is matched". hashset-2: "A file in both kinds of set is known bad". hashset-3: the RDS v3
    database is looked up by SHA-256; "the MD5 of another row is not a match". cli.md: a match is equal hashes by
    the strongest algorithm both have (SHA-256, then SHA-1, then MD5); `sets` gives the kind, the algorithm and
    the file's name in the set."""
    r, rows = run_hashset(cdexp, multi_fs, "--known-bad", sets["bad"], "--known-good", sets["good_csv"],
                          "--known-good", sets["nsrl"])
    assert r.returncode == 0, r
    got = {row["path"]: row for row in rows}
    assert set(got) == {A, B, C, E}, sorted(got)
    assert got[A]["verdict"] == "known-bad" and "by md5" in got[A]["sets"] and "evil-a.txt" in got[A]["sets"]
    assert got[B]["verdict"] == "known-good" and "by sha256" in got[B]["sets"] and "good-b.txt" in got[B]["sets"]
    assert got[C]["verdict"] == "known-good" and "by sha256" in got[C]["sets"] and "random-c.bin" in got[C]["sets"]
    assert got[E]["verdict"] == "known-bad"
    assert "known-bad" in got[E]["sets"] and "known-good" in got[E]["sets"]
    for row in rows:
        assert "known-bad" in row["sets"] or "known-good" in row["sets"]
    assert D not in got


def test_rows_carry_the_files_hashes(cdexp, multi_fs, sets, hashes):
    """cli.md "hashset": one row per file: path, deleted, size, md5, sha1, sha256, verdict, sets, note.
    `--show all`: every file hashed; `--show not-known-good`: every file no known-good set holds."""
    r, rows = run_hashset(cdexp, multi_fs, "--show", "all", "--known-bad", sets["bad"],
                          "--known-good", sets["good_csv"])
    assert r.returncode == 0, r
    assert {"path", "deleted", "size", "md5", "sha1", "sha256", "verdict", "sets", "note"} <= set(rows[0])
    got = {row["path"]: row for row in rows}
    for path, h in hashes.items():
        assert path in got, path
        for k in ("md5", "sha1", "sha256"):
            assert got[path][k].lower() == h[k]
        assert int(got[path]["size"]) == h["size"]
    ngood = run_hashset(cdexp, multi_fs, "--show", "not-known-good", "--known-bad", sets["bad"],
                        "--known-good", sets["good_csv"])[1]
    paths = {row["path"] for row in ngood}
    assert B not in paths and A in paths and C in paths
    assert E in paths            # known-bad wins over known-good
    kb = {row["path"] for row in run_hashset(cdexp, multi_fs, "--show", "known-bad", "--known-bad", sets["bad"],
                                             "--known-good", sets["good_csv"])[1]}
    assert kb == {A, E}


def test_paths_limit_what_is_hashed(cdexp, multi_fs, sets):
    """cli.md "hashset": with PATHs, only those files and the files under those folders are hashed."""
    r = cdexp("hashset", "-v", VOL, "--format", "csv", "--show", "all", "--known-bad", sets["bad"],
              multi_fs, "/dir1/dir2", "/known.txt")
    assert r.returncode == 0, r
    assert {row["path"] for row in csv.DictReader(io.StringIO(r.out))} == {B, A}


def test_max_size_skips_and_says_so(cdexp, multi_fs, sets):
    """hashset-2: "files over --max-size are not hashed and say so" (listed with no hashes and a note)."""
    r, rows = run_hashset(cdexp, multi_fs, "--show", "all", "--max-size", "1000", "--known-good", sets["nsrl"])
    assert r.returncode == 0, r
    big = [row for row in rows if row["path"] == C]
    assert big and not big[0]["sha256"] and not big[0]["md5"] and big[0]["note"], big
    assert big[0]["verdict"] == ""
    small = [row for row in rows if row["path"] == A][0]
    assert small["sha256"]


def test_registered_set(cdexp, multi_fs, sets):
    """cli.md "hashset": `hashsets add NAME PATH --known-bad` registers a set (in the configuration folder's
    hashsets.json); `--set NAME` names it; `hashsets list`; `hashsets remove NAME`."""
    import pathlib
    a = cdexp("hashsets", "add", "mybad", sets["bad"], "--known-bad")
    assert a.returncode == 0, a
    assert (pathlib.Path(cdexp.env["CDEXP_CONFIG"]) / "hashsets.json").exists()
    assert "mybad" in cdexp("hashsets", "list").out
    r, rows = run_hashset(cdexp, multi_fs, "--set", "mybad")
    assert r.returncode == 0, r
    assert {row["path"] for row in rows} == {A, E}
    assert all("mybad" in row["sets"] for row in rows)
    assert cdexp("hashsets", "remove", "mybad").returncode == 0
    assert "mybad" not in cdexp("hashsets", "list").out


def test_json_output(cdexp, multi_fs, sets):
    """cli.md "hashset": `--format json`."""
    r = cdexp("hashset", "-v", VOL, "--format", "json", "--known-bad", sets["bad"], multi_fs)
    assert r.returncode == 0, r
    text = r.out.strip()
    docs = json.loads(text) if text.startswith("[") else [json.loads(ln) for ln in text.splitlines() if ln.strip()]
    assert {d["path"] for d in docs} == {A, E}


def _refused(r):
    return r.returncode != 0 and "Traceback" not in r.err and r.out.strip() == ""


@pytest.mark.parametrize("kind", ["no-hashes", "missing", "not-rds-sqlite", "damaged-sqlite", "binary"])
def test_a_set_that_cannot_be_read_is_refused(cdexp, multi_fs, tmp_path, kind):
    """hashset-4: "Refuse a set it cannot read rather than match nothing silently": "each malformed set is
    refused with its reason". The malformed sets: a text file with no hash in it, a path that does not exist, a
    SQLite database without RDS's FILE table, a SQLite header followed by garbage, and random bytes."""
    p = tmp_path / f"set-{kind}"
    if kind == "no-hashes":
        p.write_text("this is a note, not a hash list\nnor is this\n", encoding="utf-8")
    elif kind == "not-rds-sqlite":
        c = sqlite3.connect(p)
        c.execute("CREATE TABLE other (x TEXT)")
        c.execute("INSERT INTO other VALUES ('d41d8cd98f00b204e9800998ecf8427e')")
        c.commit()
        c.close()
    elif kind == "damaged-sqlite":
        p.write_bytes(b"SQLite format 3\0" + bytes(range(256)) * 32)
    elif kind == "binary":
        import random
        p.write_bytes(random.Random(3).randbytes(8192))
    r = cdexp("hashset", "-v", VOL, "--format", "csv", "--known-bad", p, multi_fs)
    assert _refused(r), r
    assert r.err.strip(), r
