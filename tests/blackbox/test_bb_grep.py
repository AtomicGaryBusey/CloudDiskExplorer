"""Keyword, regular expression and byte search (requirements grep-1 to grep-4; cli.md "grep").

cli.md: a file is read in 4 MiB pieces and a match crossing from one into the next is found (a regular
expression's up to 4,096 bytes long); `--text` is searched as UTF-8 and as UTF-16LE. The files searched are
made here, with every match at an offset known in advance, many of them straddling the 4 MiB boundary, and
placed in a zip (an archive opens as volume 0, cli.md "Archives").
"""

import csv
import io
import json

import pytest

import bb_builders as b

MiB4 = 4 << 20
NEEDLE = b"NEEDLE-XYZ"
FILLER = b"."


def body(size: int, at: dict[int, bytes]) -> bytes:
    data = bytearray(FILLER * size)
    for off, s in at.items():
        data[off:off + len(s)] = s
    return bytes(data)


def expected():
    """name -> list of (offset, encoding) of NEEDLE, by construction."""
    files, truth = {}, {}
    # One file per split of the needle over the boundary (1 to 9 bytes before it), plus offset 0 and the end.
    for k in range(1, len(NEEDLE)):
        off = MiB4 - k
        files[f"split/s{k}.bin"] = body(MiB4 + 64, {off: NEEDLE})
        truth[f"/split/s{k}.bin"] = [(off, "utf-8")]
    files["ends.bin"] = body(MiB4 + 100, {0: NEEDLE, MiB4 + 100 - len(NEEDLE): NEEDLE})
    truth["/ends.bin"] = [(0, "utf-8"), (MiB4 + 100 - len(NEEDLE), "utf-8")]
    u16 = NEEDLE.decode().encode("utf-16-le")
    files["wide.txt"] = body(MiB4 + 50, {MiB4 - 7: u16})
    truth["/wide.txt"] = [(MiB4 - 7, "utf-16le")]
    files["none.txt"] = body(5000, {100: b"NEEDLE-XY", 200: b"EEDLE-XYZ"})
    truth["/none.txt"] = []
    # A 3,002-byte regular-expression match across the boundary (it spans it), a hex pattern, mixed case.
    long_match = b"START" + b"x" * 2993 + b"END!"
    assert len(long_match) == 3002
    files["regex.bin"] = body(MiB4 + 4000, {MiB4 - 1500: long_match, 77: bytes.fromhex("deadbeefcafe"),
                                            300: b"needle-xyz"})
    files["many.txt"] = body(10000, {i * 100: NEEDLE for i in range(1, 21)})
    truth["/many.txt"] = [(i * 100, "utf-8") for i in range(1, 21)]
    return files, truth, long_match


@pytest.fixture(scope="module")
def grep_zip(tmp_path_factory):
    files, truth, long_match = expected()
    z = b.make_zip(tmp_path_factory.mktemp("grep") / "grep.zip", files, compress=True)
    return z, truth, long_match


def rows_of(r):
    return list(csv.DictReader(io.StringIO(r.out))) if r.out.strip() else []


def test_every_match_once_wherever_it_falls(cdexp, grep_zip):
    """grep-1: "Find every match once, wherever the reads are split": the same offsets as placed, each once, for
    every split of the needle over the 4 MiB read boundary; UTF-16LE matches too (encoding column); a near miss
    is not a match."""
    z, truth, _ = grep_zip
    r = cdexp("grep", "--text", NEEDLE.decode(), "--format", "csv", z)
    assert r.returncode == 0, r
    def enc(e):
        return "utf-16le" if "16" in e else "utf-8"
    got = {}
    for row in rows_of(r):
        if row["path"] != "/regex.bin":
            got.setdefault(row["path"], []).append((int(row["offset"]), enc(row["encoding"].lower())))
    want = {p: sorted((o, enc(e)) for o, e in v) for p, v in truth.items() if v}
    assert {p: sorted(v) for p, v in got.items()} == want


def test_regular_expression_across_reads(cdexp, grep_zip):
    """grep-2: "a 3,002-byte match across three reads": a regular expression's match crossing a piece boundary
    is found (up to 4,096 bytes long), at its offset."""
    z, _, long_match = grep_zip
    r = cdexp("grep", "--regex", r"START x{2993}END!".replace(" ", ""), "--format", "csv", z)
    assert r.returncode == 0, r
    rows = rows_of(r)
    assert [(row["path"], int(row["offset"])) for row in rows] == [("/regex.bin", MiB4 - 1500)]


def test_hex_pattern(cdexp, grep_zip):
    """grep-2: `--hex` bytes."""
    z, _, _ = grep_zip
    r = cdexp("grep", "--hex", "deadbeefcafe", "--format", "csv", z)
    assert r.returncode == 0, r
    assert [(row["path"], int(row["offset"])) for row in rows_of(r)] == [("/regex.bin", 77)]


def test_case_folding(cdexp, grep_zip):
    """grep-2: `-i` ignores the case of ASCII letters; without it, case counts."""
    z, _, _ = grep_zip
    plain = cdexp("grep", "--text", "needle-xyz", "--name", "regex.bin", "--format", "csv", z)
    assert [(row["path"], int(row["offset"])) for row in rows_of(plain)] == [("/regex.bin", 300)]
    folded = cdexp("grep", "-i", "--text", "needle-xyz", "--name", "regex.bin", "--format", "csv", z)
    assert [int(row["offset"]) for row in rows_of(folded)] == [300]
    many = cdexp("grep", "-i", "--text", "needle-xyz", "--name", "many.txt", "--format", "csv", z)
    assert len(rows_of(many)) == 20


def test_bad_expression_refused(cdexp, grep_zip):
    """grep-2: "a bad expression refused"."""
    z, _, _ = grep_zip
    r = cdexp("grep", "--regex", "(unclosed", z)
    assert r.returncode in (1, 2), r
    assert r.out.strip() == "" and "Traceback" not in r.err


def test_hit_limits_and_context(cdexp, grep_zip):
    """grep-3: "the last hit kept is marked 'more'; context shown around the hit". cli.md: at most --max-hits
    matches in all, --max-file-hits per file; `context` is the bytes around the match as text, the match in
    brackets."""
    z, _, _ = grep_zip
    r = cdexp("grep", "--text", NEEDLE.decode(), "--name", "many.txt", "--max-hits", "3", "--format", "csv", z)
    assert r.returncode == 0, r
    rows = rows_of(r)
    assert [int(row["offset"]) for row in rows] == [100, 200, 300]
    for row in rows:
        assert "[" + NEEDLE.decode() + "]" in row["context"], row
    assert "more" in rows[-1].get("note", "").lower(), rows[-1]     # the last hit kept is marked
    assert not any("more" in row.get("note", "").lower() for row in rows[:-1])
    f = cdexp("grep", "--text", NEEDLE.decode(), "--max-file-hits", "2", "--format", "csv", z)
    per = {}
    for row in rows_of(f):
        per[row["path"]] = per.get(row["path"], 0) + 1
    assert per["/many.txt"] == 2 and max(per.values()) <= 2


def test_limits_the_files_searched(cdexp, grep_zip):
    """cli.md "grep": `--name` (`*` and `?`), `--under` a folder, `--exclude` whole-path patterns; files larger
    than `--max-size` are skipped and the notes say what was not searched."""
    z, _, _ = grep_zip
    under = cdexp("grep", "--text", NEEDLE.decode(), "--under", "/split", "--format", "csv", z)
    assert {row["path"] for row in rows_of(under)} == {f"/split/s{k}.bin" for k in range(1, len(NEEDLE))}
    excl = cdexp("grep", "--text", NEEDLE.decode(), "--exclude", "/split/*", "--format", "csv", z)
    assert not any(row["path"].startswith("/split/") for row in rows_of(excl))
    small = cdexp("grep", "--text", NEEDLE.decode(), "--max-size", "20000", "--format", "csv", z)
    assert {row["path"] for row in rows_of(small)} == {"/many.txt"}
    assert small.err.strip()


def test_json_rows(cdexp, grep_zip):
    """cli.md "grep": one row per match: path, offset, pattern, encoding, context, size, deleted, ref."""
    z, _, _ = grep_zip
    r = cdexp("grep", "--text", NEEDLE.decode(), "--name", "ends.bin", "--format", "json", z)
    assert r.returncode == 0, r
    text = r.out.strip()
    docs = json.loads(text) if text.startswith("[") else [json.loads(ln) for ln in text.splitlines() if ln.strip()]
    assert len(docs) == 2
    for d in docs:
        assert {"path", "offset", "pattern", "encoding", "context", "size", "deleted", "ref"} <= set(d)
        assert int(d["size"]) == MiB4 + 100


def test_the_grep_command_on_a_disk(cdexp, multi_fs):
    """grep-4: "the grep command finds the seeded text in the files that hold it". make-images.sh writes
    `azvhd fixture known content` to /known.txt only; on ext4 (no file of the tree holds it besides that one) the
    match is that file at offset 0, and a string written nowhere matches nothing."""
    r = cdexp("grep", "-v", "0", "--text", "azvhd fixture known content", "--format", "csv", multi_fs)
    assert r.returncode == 0, r
    assert [(row["path"], int(row["offset"])) for row in rows_of(r)] == [("/known.txt", 0)]
    n = cdexp("grep", "-v", "0", "--text", "this text was never written 0x5e3a", "--format", "csv", multi_fs)
    assert n.returncode == 0 and rows_of(n) == [], n
    nt = cdexp("grep", "-v", "2", "--text", "ZoneId=3", "--format", "csv", multi_fs)
    assert "/known.txt" not in {row["path"] for row in rows_of(nt)}   # streams are not searched (cli.md)
    m = cdexp("grep", "-v", "1", "--text", "file 299", "--format", "csv", multi_fs)
    assert [row["path"] for row in rows_of(m)] == ["/dir1/many-299.txt"]
