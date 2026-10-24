"""Hash sets (cdexp/hashset.py) and `cdexp hashset` on tests/fixtures/ntfs-meta.img.gz: three of its files put in
three sets of three forms (an md5sum list, a hashdeep CSV, a database shaped as NSRL RDS v3's), the rest in none."""

import csv
import gzip
import hashlib
import io
import json
import sqlite3
from pathlib import Path

import pytest

from cdexp import cli, hashset
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def volume(tmp_path, env, capsysbinary):  # noqa: F811
    image = tmp_path / "ntfs.img"
    image.write_bytes(gzip.decompress((FIXTURES / "ntfs-meta.img.gz").read_bytes()))
    contents = {}
    for name in ("ea.txt", "owned.txt", "objid.txt"):
        cli.main(["cat", str(image), "/" + name])
        contents[name] = capsysbinary.readouterr().out
    return image, contents


def _run(capsysbinary, *args) -> list[dict]:
    cli.main(["hashset", *map(str, args)])
    return list(csv.DictReader(io.StringIO(capsysbinary.readouterr().out.decode())))


def test_three_forms_three_verdicts(volume, tmp_path, capsysbinary):
    image, contents = volume
    good_list = tmp_path / "good.md5"
    good_list.write_text(f"# known good\n{hashlib.md5(contents['ea.txt']).hexdigest()}  ea.txt\n")
    bad_csv = tmp_path / "bad.hashdeep"
    data = contents["owned.txt"]
    bad_csv.write_text(f"%%%% HASHDEEP-1.0\n%%%% size,md5,sha256,filename\n## made by hand\n{len(data)},"
                       f"{hashlib.md5(data).hexdigest()},{hashlib.sha256(data).hexdigest()},C:\\bad\\owned.txt\n")
    rds = tmp_path / "rds.db"
    db = sqlite3.connect(rds)
    db.execute("CREATE TABLE FILE (sha256 TEXT, sha1 TEXT, md5 TEXT, crc32 TEXT, file_name TEXT, file_size INT, "
               "package_id INT)")
    db.execute("INSERT INTO FILE (sha1, file_name) VALUES (?, 'objid.txt')",
               (hashlib.sha1(contents["objid.txt"]).hexdigest().upper(),))       # RDS's hex is upper case
    db.commit()
    db.close()
    cli.main(["hashsets", "add", "rds", str(rds), "--known-good"])
    assert "registered rds (known-good): SQLite table FILE, md5, sha1, sha256" in capsysbinary.readouterr().out.decode()
    common = [image, "--set", "rds", "--known-good", good_list, "--known-bad", bad_csv]
    matches = {r["path"]: r for r in _run(capsysbinary, *common)}
    assert set(matches) == {"/ea.txt", "/owned.txt", "/objid.txt"}
    assert matches["/ea.txt"]["verdict"] == "known-good" and matches["/ea.txt"]["sets"] == \
        "good (known-good, by md5: ea.txt)"
    assert matches["/owned.txt"]["verdict"] == "known-bad" and matches["/owned.txt"]["sets"] == \
        "bad (known-bad, by sha256: C:\\bad\\owned.txt)"
    assert matches["/objid.txt"]["sets"] == "rds (known-good, by sha1: objid.txt)"
    assert matches["/ea.txt"]["sha256"] == hashlib.sha256(contents["ea.txt"]).hexdigest()
    assert [r["path"] for r in _run(capsysbinary, *common, "--show", "known-bad")] == ["/owned.txt"]
    left = {r["path"] for r in _run(capsysbinary, *common, "--show", "not-known-good")}
    every = {r["path"] for r in _run(capsysbinary, *common, "--show", "all")}
    assert "/owned.txt" in left and not left & {"/ea.txt", "/objid.txt"} and every == left | {"/ea.txt", "/objid.txt"}
    only = _run(capsysbinary, *common, "/ea.txt", "/owned.txt", "--show", "all")
    assert [r["path"] for r in only] == ["/ea.txt", "/owned.txt"]


def test_a_file_in_both_kinds_is_known_bad_and_big_files_can_be_skipped(volume, tmp_path, capsysbinary):
    image, contents = volume
    digest = hashlib.sha256(contents["ea.txt"]).hexdigest()
    (tmp_path / "g.txt").write_text(digest + "\n")
    (tmp_path / "b.txt").write_text(digest + "\n")
    rows = _run(capsysbinary, image, "--known-good", tmp_path / "g.txt", "--known-bad", tmp_path / "b.txt")
    assert [(r["path"], r["verdict"]) for r in rows] == [("/ea.txt", "known-bad")]
    rows = _run(capsysbinary, image, "--known-bad", tmp_path / "b.txt", "--max-size", 1, "--show", "all")
    assert all(r["md5"] == "" and "over --max-size 1" in r["note"] for r in rows if int(r["size"] or 0) > 1)


def test_set_forms_and_refusals(tmp_path):
    empty_md5, empty_sha1 = hashlib.md5(b"").hexdigest(), hashlib.sha1(b"").hexdigest()
    nsrl = tmp_path / "NSRLFile.txt"           # RDS 2.x: quoted CSV, a header naming SHA-1 and MD5
    nsrl.write_text('"SHA-1","MD5","CRC32","FileName","FileSize","ProductCode","OpSystemCode","SpecialCode"\n'
                    f'"{empty_sha1.upper()}","{empty_md5.upper()}","00000000","empty.dat",0,1,"358",""\n')
    found = hashset.load("nsrl2", "known-good", str(nsrl))
    assert found.lookup({"sha1": {empty_sha1}, "md5": {empty_md5}}) == {("sha1", empty_sha1): "empty.dat",
                                                                       ("md5", empty_md5): "empty.dat"}
    with pytest.raises(hashset.HashSetError, match="no MD5, SHA-1 or SHA-256 hashes found"):
        (tmp_path / "none.txt").write_text("hello\nworld\n")
        hashset.load("none", "known-good", str(tmp_path / "none.txt"))
    with pytest.raises(hashset.HashSetError, match="known-good or known-bad"):
        hashset.load("x", "good", str(nsrl))
    with pytest.raises(hashset.HashSetError, match="letters, digits"):
        hashset.register(tmp_path / "config", "../evil", "known-good", str(nsrl))
    other = tmp_path / "other.db"
    sqlite3.connect(other).execute("CREATE TABLE t (x TEXT)").connection.commit()
    with pytest.raises(hashset.HashSetError, match="no table of md5, sha1 or sha256 columns"):
        hashset.load("o", "known-good", str(other))
    with pytest.raises(hashset.HashSetError, match="no hash set 'nope'"):
        hashset.named(tmp_path / "config", "nope")


def test_a_text_set_stops_at_its_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(hashset, "MAX_TEXT_HASHES", 2)
    path = tmp_path / "many.txt"
    path.write_text("".join(hashlib.md5(bytes([n])).hexdigest() + "\n" for n in range(5)))
    found = hashset.load("many", "known-bad", str(path))
    assert len(found.hashes["md5"]) == 2 and "only the first 2 hashes loaded" in found.notes[0]


def test_the_api_names_registered_sets_only(volume, tmp_path, server, capsysbinary):  # noqa: F811
    """The API takes the names of registered sets, never a path on this computer: a set_files field is ignored."""
    from cdexp.gui import analysis
    from cdexp.gui.state import ApiError

    image, contents = volume
    listed = tmp_path / "bad.sha256"
    listed.write_text(hashlib.sha256(contents["owned.txt"]).hexdigest() + "  owned.txt\n")
    cli.main(["hashsets", "add", "bad", str(listed), "--known-bad"])
    capsysbinary.readouterr()
    opts = analysis.Analyses._options("hashset", {"sets": "bad", "set_files": [["known-bad", "/etc/passwd"]]})
    assert opts.sets == ["bad"] and opts.set_files is None
    for bad in ({}, {"sets": ["nope"]}, {"sets": ["bad"], "show": "x"}, {"sets": ["bad"], "deleted": "yes"},
                {"sets": ["bad"], "max_size": -1}):
        with pytest.raises(ApiError):
            analysis.Analyses._options("hashset", bad)
    assert server.json("GET", "/api/hashsets") == [{"name": "bad", "kind": "known-bad"}]     # names, no paths
    server.json("POST", "/api/disks", {"name": "hs", "url": str(image)}, expect=201)
    job = server.json("POST", vol_url("hs", "0", "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"     # cat above may have indexed it
    job = server.json("POST", vol_url("hs", "0", "analysis/hashset"), {"sets": ["bad"]}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    rows = server.json("GET", f"/api/jobs/{job['id']}/result")["rows"]
    assert [(r["path"], r["verdict"], r["sets"]) for r in rows] == [
        ("/owned.txt", "known-bad", "bad (known-bad, by sha256: owned.txt)")]
    assert {"hashset", "hashsets-list", "check-archive-path", "registry-out-of-sequence"} <= set(
        server.json("GET", "/api/info")["features"])
