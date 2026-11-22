"""File system listing and extraction on ext4, XFS and NTFS (requirements listing-1, listing-3; cli.md "ls",
"find", "cat", "stat", "Path syntax", "Exit status").

Ground truth: tests/fixtures/manifest.json (SHA-256 of every file, the deleted path, the stream) and
tests/fixtures/make-images.sh, which says what each file holds (known.txt, the Zone.Identifier stream, the
random file from Python's random.seed(7)).
"""

import hashlib
import json
import random

import pytest

from conftest import FIXTURES

MANIFEST = json.loads((FIXTURES / "manifest.json").read_text(encoding="utf-8"))
VOLUMES = {"0": "ext", "1": "xfs", "2": "ntfs"}
KNOWN = b"azvhd fixture known content\n"
ZONE = b"[ZoneTransfer]\r\nZoneId=3\r\n"


def random_1m() -> bytes:
    rnd = random.Random()
    rnd.seed(7)
    return rnd.randbytes(1024 * 1024 + 17)


def test_ground_truth_agrees_with_its_build_script():
    """The manifest's hashes of the files make-images.sh writes, recomputed here (so the tests below rest on two
    independent statements of the same ground truth)."""
    files = MANIFEST["files"]
    assert files["/known.txt"] == hashlib.sha256(KNOWN).hexdigest()
    assert files["/random-1M.bin"] == hashlib.sha256(random_1m()).hexdigest()
    assert files["/dir1/dir2/nested.txt"] == hashlib.sha256(b"nested\n").hexdigest()
    assert files["/dir1/many-17.txt"] == hashlib.sha256(b"file 17\n").hexdigest()
    assert len([p for p in files if p.startswith("/dir1/many-")]) == 300


def test_info_lists_the_three_volumes(cdexp, multi_fs):
    """cli.md "info": one line per volume, `[LABEL] SIZE KIND DESCRIPTION @OFFSET`; the fixture is ext4 at
    1 MiB, XFS at 33 MiB, NTFS at 353 MiB (make-images.sh)."""
    r = cdexp("info", multi_fs)
    assert r.returncode == 0, r
    lines = {ln.split()[0]: ln for ln in r.out.splitlines() if ln.strip().startswith("[")}
    assert set(lines) == {"[0]", "[1]", "[2]"}
    for label, kind in VOLUMES.items():
        assert lines[f"[{label}]"].split()[2] == kind
    assert lines["[0]"].rstrip().endswith(f"@{1 << 20}") or f"@{1 << 20}" in lines["[0]"]
    assert f"@{33 << 20}" in lines["[1]"]
    assert f"@{353 << 20}" in lines["[2]"]


@pytest.mark.parametrize("label", list(VOLUMES))
def test_every_manifest_file_is_found_and_extracts_with_its_hash(cdexp, multi_fs, tmp_path, label):
    """listing-1: "every manifest path is in the index and its extracted SHA-256 is the manifest's".
    `find DISK '*'` lists the whole volume (cli.md "find"); `cp -r` writes each file at its volume path under
    OUTPUT (cli.md "cp", Layout). The SHA-256 is recomputed here from the bytes written."""
    found = cdexp("find", "-v", label, multi_fs, "*")
    assert found.returncode == 0, found
    listed = set()
    for ln in found.out.splitlines():
        parts = ln.split(None, 2)
        if len(parts) == 3:
            listed.add(parts[2].split("  @")[0])
    missing = [p for p in MANIFEST["files"] if p not in listed]
    assert not missing, missing[:10]

    out = tmp_path / "out"
    r = cdexp("cp", "-v", label, "-o", out, "-r", multi_fs, "/")
    assert r.returncode == 0, r
    bad = {}
    for path, want in MANIFEST["files"].items():
        f = out / path.lstrip("/")
        got = hashlib.sha256(f.read_bytes()).hexdigest() if f.is_file() else None
        if got != want:
            bad[path] = got
    assert not bad, bad


@pytest.mark.parametrize("label", list(VOLUMES))
def test_cat_writes_the_bytes_unchanged(cdexp, multi_fs, label):
    """cli.md "cat": the bytes are written unchanged. known.txt and the seeded 1 MiB + 17 byte file
    (make-images.sh) are compared with the bytes regenerated here."""
    r = cdexp("cat", "-v", label, multi_fs, "/known.txt")
    assert r.returncode == 0 and r.stdout == KNOWN, r
    r = cdexp("cat", "-v", label, multi_fs, "/random-1M.bin")
    assert r.returncode == 0, r.err
    assert r.stdout == random_1m()
    u = cdexp("cat", "-v", label, multi_fs, "/ünïcødé-名前.txt")
    assert u.returncode == 0 and u.stdout == b"unicode\n", u


@pytest.mark.parametrize("label", list(VOLUMES))
def test_cat_ranges(cdexp, multi_fs, label):
    """cli.md "cat": --offset/--length (decimal or 0x hex) and --tail write only that range; ranges joined
    are the whole file."""
    data = random_1m()
    a = cdexp("cat", "-v", label, "--offset", "0", "--length", "500000", multi_fs, "/random-1M.bin")
    b_ = cdexp("cat", "-v", label, "--offset", "500000", multi_fs, "/random-1M.bin")
    t = cdexp("cat", "-v", label, "--tail", "0x11", multi_fs, "/random-1M.bin")
    h = cdexp("cat", "-v", label, "--offset", "0x100", "--length", "0x10", multi_fs, "/random-1M.bin")
    assert a.stdout + b_.stdout == data
    assert t.stdout == data[-17:]
    assert h.stdout == data[256:272]


def test_ntfs_stream_reads_as_written(cdexp, multi_fs):
    """listing-3: "Zone.Identifier reads as written" (`PATH:STREAM`, cli.md "Path syntax"); also the Windows
    form `PATH:STREAM:$DATA`."""
    r = cdexp("cat", "-v", "2", multi_fs, "/known.txt:Zone.Identifier")
    assert r.returncode == 0 and r.stdout == ZONE, r
    r2 = cdexp("cat", "-v", "2", multi_fs, "/known.txt:Zone.Identifier:$DATA")
    assert r2.returncode == 0 and r2.stdout == ZONE, r2
    main = cdexp("cat", "-v", "2", multi_fs, "/known.txt::$DATA")
    assert main.returncode == 0 and main.stdout == KNOWN, main


def test_ntfs_stream_is_listed(cdexp, multi_fs):
    """cli.md "ls": the long format names a file's streams `[+1 stream: Zone.Identifier]`; cli.md "stat": one
    `stream :NAME  SIZE` line per stream."""
    r = cdexp("ls", "-l", "-v", "2", multi_fs, "/")
    assert r.returncode == 0, r
    line = [ln for ln in r.out.splitlines() if "known.txt" in ln]
    assert line and "Zone.Identifier" in line[0] and "+1 stream" in line[0], r.out
    s = cdexp("stat", "-v", "2", multi_fs, "/known.txt")
    assert s.returncode == 0, s
    assert any(ln.split()[:3] == ["stream", ":Zone.Identifier", str(len(ZONE))] for ln in s.out.splitlines()), s.out


def test_ntfs_deleted_entry_is_listed_as_deleted(cdexp, multi_fs):
    """listing-3: "the deleted file is flagged deleted". cli.md "ls": in the long format a following `x` marks a
    deleted entry; `--no-deleted` hides it. cli.md "find": `--deleted-only`; deleted entries end with `  @N`.
    cli.md "stat": `deleted  True`."""
    name = MANIFEST["deleted"].lstrip("/")
    r = cdexp("ls", "-l", "-v", "2", multi_fs, "/")
    assert r.returncode == 0, r
    rows = [ln for ln in r.out.splitlines() if ln.rstrip().endswith(name)]
    assert rows and rows[0].split()[0] == "-x", r.out
    others = [ln for ln in r.out.splitlines() if ln.rstrip().endswith("known.txt") or "random-1M.bin" in ln]
    assert others and all(ln.split()[0] in ("-", "d") for ln in others)
    hidden = cdexp("ls", "-v", "2", "--no-deleted", multi_fs, "/")
    assert name not in hidden.out
    f = cdexp("find", "-v", "2", "--deleted-only", multi_fs, "*")
    paths = [ln for ln in f.out.splitlines() if f"/{name}" in ln]
    assert paths and "  @" in paths[0], f.out
    assert not any("/known.txt" in ln for ln in f.out.splitlines())
    s = cdexp("stat", "-v", "2", multi_fs, MANIFEST["deleted"])
    assert s.returncode == 0, s
    assert any(ln.split()[:2] == ["deleted", "True"] for ln in s.out.splitlines()), s.out


def test_stat_gives_exact_size_and_ref(cdexp, multi_fs):
    """cli.md "stat": `path`, `kind`, `size` (exact bytes), `ref`; and `@N` addresses the entry by that number
    (cli.md "Path syntax")."""
    for label in VOLUMES:
        s = cdexp("stat", "-v", label, multi_fs, "/random-1M.bin")
        assert s.returncode == 0, s
        kv = {ln.split(None, 1)[0]: ln.split(None, 1)[1].strip() for ln in s.out.splitlines() if ln.strip()
              and len(ln.split(None, 1)) == 2}
        assert kv["size"] == str(1024 * 1024 + 17)
        assert kv["kind"] == "file"
        assert kv["deleted"] == "False"
        by_ref = cdexp("cat", "-v", label, multi_fs, "@" + kv["ref"])
        assert by_ref.returncode == 0 and by_ref.stdout == random_1m()


def test_path_case_rules(cdexp, multi_fs):
    """cli.md "Path syntax": on NTFS path lookups ignore case; on ext and XFS they are case-sensitive.
    `find` matches ASCII letters without regard to case on every filesystem."""
    n = cdexp("cat", "-v", "2", multi_fs, "/KNOWN.TXT")
    assert n.returncode == 0 and n.stdout == KNOWN, n
    for label in ("0", "1"):
        e = cdexp("cat", "-v", label, multi_fs, "/KNOWN.TXT")
        assert e.returncode == 1, e
        f = cdexp("find", "-v", label, multi_fs, "KNOWN.TXT")
        assert any(ln.endswith("/known.txt") for ln in f.out.splitlines()), f


def test_ls_sorts_directories_first(cdexp, multi_fs):
    """cli.md "ls": directories come first, then other entries, sorted by name without regard to case; the
    short format prints `/` after directories."""
    for label in VOLUMES:
        r = cdexp("ls", "-v", label, "--no-deleted", multi_fs, "/")
        assert r.returncode == 0, r
        names = [ln for ln in r.out.splitlines() if ln and not ln.startswith("$") and "lost+found" not in ln]
        dirs = [n for n in names if n.endswith("/")]
        files = [n for n in names if not n.endswith("/")]
        assert names == dirs + files, names
        assert "dir1/" in dirs and "empty/" in dirs
        assert files == sorted(files, key=str.casefold)
        assert {"known.txt", "random-1M.bin", "ünïcødé-名前.txt"} <= set(files)
        d = cdexp("ls", "-v", label, multi_fs, "/dir1")
        many = [ln for ln in d.out.splitlines() if ln.startswith("many-")]
        assert len(many) == 300


def test_tree_depth(cdexp, multi_fs):
    """cli.md "tree": directories have a trailing `/`; `-d 1` shows only the immediate children."""
    r = cdexp("tree", "-v", "0", "-d", "1", multi_fs, "/")
    assert r.returncode == 0, r
    assert "dir1/" in r.out and "nested.txt" not in r.out and "many-1.txt" not in r.out
    full = cdexp("tree", "-v", "0", multi_fs, "/dir1")
    assert "nested.txt" in full.out


def test_find_wildcards(cdexp, multi_fs):
    """cli.md "find": `*` matches any run of characters and `?` one character; output sorted by path,
    `FLAGS SIZE PATH`; `--under PATH`; `--kind dir`."""
    r = cdexp("find", "-v", "1", multi_fs, "many-1?.txt")
    paths = [ln.split(None, 2)[2] for ln in r.out.splitlines() if ln.strip()]
    assert paths == sorted(paths)
    assert set(paths) == {f"/dir1/many-1{i}.txt" for i in range(10)}
    u = cdexp("find", "-v", "1", "--under", "/dir1/dir2", multi_fs, "*")
    assert [ln.split(None, 2)[2] for ln in u.out.splitlines() if ln.strip()] == ["/dir1/dir2/nested.txt"]
    k = cdexp("find", "-v", "1", "--kind", "dir", multi_fs, "*")
    kd = {ln.split(None, 2)[2] for ln in k.out.splitlines() if ln.strip()}
    assert {"/dir1", "/dir1/dir2", "/empty"} <= kd and "/known.txt" not in kd


def test_expected_errors_exit_1(cdexp, multi_fs, tmp_path):
    """cli.md "Exit status": 1 for an expected error reported as a one-line message: `not found: PATH`,
    `unknown disk ...`, `no volume '9'; available: 0, 1`; 2 for invalid arguments. cat refuses directories."""
    nf = cdexp("cat", "-v", "2", multi_fs, "/no-such-file")
    assert nf.returncode == 1 and "not found" in nf.err, nf
    nv = cdexp("ls", "-v", "9", multi_fs, "/")
    assert nv.returncode == 1 and "no volume '9'" in nv.err and "0, 1, 2" in nv.err, nv
    ud = cdexp("ls", tmp_path / "no-such-image.img", "/")
    assert ud.returncode == 1 and "unknown disk" in ud.err, ud
    d = cdexp("cat", "-v", "2", multi_fs, "/dir1")
    assert d.returncode == 1, d
    bad = cdexp("ls", "--no-such-option", multi_fs)
    assert bad.returncode == 2, bad
    for r in (nf, nv, ud, d):
        assert "Traceback" not in r.err


def test_dash_without_cdexp_url(cdexp):
    """cli.md "The DISK argument": `-` reads the URL from CDEXP_URL; unset, the command fails with
    `CDEXP_URL is not set`."""
    r = cdexp("info", "-")
    assert r.returncode == 1 and "CDEXP_URL is not set" in r.err, r


def test_reading_never_changes_the_image(cdexp, multi_fs):
    """docs/forensics/evidence-handling.md: browsing, indexing and extracting do not write to the evidence.
    The image's SHA-256 before and after a round of commands is the same."""
    from conftest import sha256_file
    before = sha256_file(multi_fs)
    for label in VOLUMES:
        cdexp("index", "-v", label, multi_fs)
        cdexp("timeline", "-v", label, multi_fs)
    assert sha256_file(multi_fs) == before


def test_index_prints_json_metadata(cdexp, multi_fs):
    """cli.md "index": prints the index's metadata as JSON with string values: `fs_type`, `volume`, `complete`
    ("1"), `schema` (9, cli.md "The index")."""
    for label, kind in VOLUMES.items():
        r = cdexp("index", "-v", label, multi_fs)
        assert r.returncode == 0, r
        meta = json.loads(r.out)
        assert all(isinstance(v, str) for v in meta.values()), meta
        assert meta["volume"] == label
        assert meta["complete"] == "1"
        assert meta["schema"].isdigit()
        assert kind in meta["fs_type"].lower()


def test_index_schema_is_the_documented_one(cdexp, multi_fs):
    """cli.md "The index": "An index is reused only if it was completed, has the current schema version (N)";
    cli.md "index": the JSON's `schema` key is the schema version. The number is read from cli.md, so the test
    holds the documentation and the program to each other (finding 2: cli.md said 9 while the index was at 20)."""
    import re
    from pathlib import Path

    text = (Path(__file__).resolve().parents[2] / "docs" / "user-guide" / "cli.md").read_text(encoding="utf-8")
    stated = re.findall(r"has the current schema version \((\d+)", text)
    r = cdexp("index", "-v", "0", multi_fs)
    assert r.returncode == 0, r
    assert len(stated) == 1 and json.loads(r.out)["schema"] == stated[0]
