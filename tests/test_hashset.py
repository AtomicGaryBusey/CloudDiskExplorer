"""Hash sets (cdexp/hashset.py) and `cdexp hashset` on tests/fixtures/ntfs-meta.img.gz: three of its files put in
three sets of three forms (an md5sum list, a hashdeep CSV, a database shaped as NSRL RDS v3's), the rest in none."""

import csv
import hashlib
import io
import json
import sqlite3
from pathlib import Path
from types import SimpleNamespace

import pytest

from cdexp import cli, hashset, ops, validation
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)
import fixturecopy

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def volume(tmp_path, env, capsysbinary):  # noqa: F811
    image = tmp_path / "ntfs.img"
    fixturecopy.unpack(FIXTURES / "ntfs-meta.img.gz", image)
    contents = {}
    for name in ("ea.txt", "owned.txt", "objid.txt"):
        cli.main(["cat", str(image), "/" + name])
        contents[name] = capsysbinary.readouterr().out
    return image, contents


def _run(capsysbinary, *args) -> list[dict]:
    cli.main(["hashset", *map(str, args)])
    return list(csv.DictReader(io.StringIO(capsysbinary.readouterr().out.decode())))


def test_three_forms_three_verdicts(volume, tmp_path, capsysbinary, record_property):
    image, contents = volume
    good_list = tmp_path / "good.md5"
    good_list.write_text(f"# known good\n{hashlib.md5(contents['ea.txt']).hexdigest()}  ea.txt\n", encoding="utf-8")
    bad_csv = tmp_path / "bad.hashdeep"
    data = contents["owned.txt"]
    bad_csv.write_text(f"%%%% HASHDEEP-1.0\n%%%% size,md5,sha256,filename\n## made by hand\n{len(data)},"
                       f"{hashlib.md5(data).hexdigest()},{hashlib.sha256(data).hexdigest()},C:\\bad\\owned.txt\n", encoding="utf-8")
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
    validation.record(record_property, "files matched against files placed in a set",
                      {"/ea.txt", "/owned.txt", "/objid.txt"}, set(matches))
    assert set(matches) == {"/ea.txt", "/owned.txt", "/objid.txt"}
    assert matches["/ea.txt"]["verdict"] == "md5-only" and matches["/ea.txt"]["sets"] == \
        "good (known-good, by md5 alone: a lead, not set aside: ea.txt)"
    assert matches["/owned.txt"]["verdict"] == "known-bad" and matches["/owned.txt"]["sets"] == \
        "bad (known-bad, by sha256: C:\\bad\\owned.txt)"
    assert matches["/objid.txt"]["sets"] == "rds (known-good, by sha1: objid.txt)"
    assert matches["/ea.txt"]["sha256"] == hashlib.sha256(contents["ea.txt"]).hexdigest()
    assert [r["path"] for r in _run(capsysbinary, *common, "--show", "known-bad")] == ["/owned.txt"]
    left = {r["path"] for r in _run(capsysbinary, *common, "--show", "not-known-good")}
    every = {r["path"] for r in _run(capsysbinary, *common, "--show", "all")}
    assert {"/owned.txt", "/ea.txt"} <= left and "/objid.txt" not in left and every == left | {"/objid.txt"}
    only = _run(capsysbinary, *common, "/ea.txt", "/owned.txt", "--show", "all")
    assert [r["path"] for r in only] == ["/ea.txt", "/owned.txt"]


def test_the_summary_counts_the_files_with_no_hash_by_why(volume, tmp_path, monkeypatch):
    """No match of a file that was not hashed is no answer (2026-12-30): counted, and with the hashed ones they are all."""
    from cdexp import files

    image, _ = volume
    known = tmp_path / "none.sha256"
    known.write_text("1" * 64 + "  x\n", encoding="utf-8")
    real, why = files.stream, {"/ea.txt": files.CutShort("its archive ends"), "/owned.txt": files.NeverRead("1 sector"),
                               "/objid.txt": OSError(5, "bad")}

    def stream(volume, disk, row, *rest, **more):
        if row["path"] in why:
            raise why[row["path"]]
        return real(volume, disk, row, *rest, **more)

    def summary(**options):
        session = cli.Session(SimpleNamespace(disk=str(image), volume="auto"))
        try:
            result = ops.run_hashset(session, SimpleNamespace(path=None, set_files=[("known-bad", str(known))], **options), lambda text: None)
            list(result.rows)
            return dict(result.summary), result.notes
        finally:
            session.close()

    keys = ("not_read", "cut_short", "never_read", "over_max_size")
    whole, notes = summary()
    assert [whole[k] for k in keys] == [0, 0, 0, 0] and whole["hashed"] == whole["files"]
    assert not any("max-size" in n for n in notes)
    small, notes = summary(max_size=0)
    assert small["over_max_size"] > 1 and small["hashed"] + small["over_max_size"] == small["files"] == whole["files"]
    assert f"{small['over_max_size']} file(s) not hashed, so in no set: each is over --max-size 0" in notes
    monkeypatch.setattr(files, "stream", stream)
    some, notes = summary()
    assert [some[k] for k in keys] == [1, 1, 1, 0] and some["hashed"] + 3 == some["files"] == whole["files"]
    assert sum(n.startswith("1 file(s) not ") for n in notes) == 3


def test_a_file_in_both_kinds_is_known_bad_and_big_files_can_be_skipped(volume, tmp_path, capsysbinary):
    image, contents = volume
    digest = hashlib.sha256(contents["ea.txt"]).hexdigest()
    (tmp_path / "g.txt").write_text(digest + "\n", encoding="utf-8")
    (tmp_path / "b.txt").write_text(digest + "\n", encoding="utf-8")
    rows = _run(capsysbinary, image, "--known-good", tmp_path / "g.txt", "--known-bad", tmp_path / "b.txt")
    assert [(r["path"], r["verdict"]) for r in rows] == [("/ea.txt", "known-bad")]
    rows = _run(capsysbinary, image, "--known-bad", tmp_path / "b.txt", "--max-size", 1, "--show", "all")
    assert all(r["md5"] == "" and "over --max-size 1" in r["note"] for r in rows if int(r["size"] or 0) > 1)


def test_set_forms_and_refusals(tmp_path):
    empty_md5, empty_sha1 = hashlib.md5(b"").hexdigest(), hashlib.sha1(b"").hexdigest()
    nsrl = tmp_path / "NSRLFile.txt"           # RDS 2.x: quoted CSV, a header naming SHA-1 and MD5
    nsrl.write_text('"SHA-1","MD5","CRC32","FileName","FileSize","ProductCode","OpSystemCode","SpecialCode"\n'
                    f'"{empty_sha1.upper()}","{empty_md5.upper()}","00000000","empty.dat",0,1,"358",""\n', encoding="utf-8")
    found = hashset.load("nsrl2", "known-good", str(nsrl))
    assert found.lookup({"sha1": {empty_sha1}, "md5": {empty_md5}}) == {("sha1", empty_sha1): "empty.dat",
                                                                       ("md5", empty_md5): "empty.dat"}
    with pytest.raises(hashset.HashSetError, match="no MD5, SHA-1 or SHA-256 hashes found"):
        (tmp_path / "none.txt").write_text("hello\nworld\n", encoding="utf-8")
        hashset.load("none", "known-good", str(tmp_path / "none.txt"))
    with pytest.raises(hashset.HashSetError, match="known-good or known-bad"):
        hashset.load("x", "good", str(nsrl))
    with pytest.raises(hashset.HashSetError, match="letters, digits"):
        hashset.register(tmp_path / "config", "../evil", "known-good", str(nsrl))
    other = tmp_path / "other.db"
    made = sqlite3.connect(other)
    made.execute("CREATE TABLE t (x TEXT)")
    made.commit()
    made.close()
    with pytest.raises(hashset.HashSetError, match="no table of md5, sha1 or sha256 columns"):
        hashset.load("o", "known-good", str(other))
    with pytest.raises(hashset.HashSetError, match="no hash set 'nope'"):
        hashset.named(tmp_path / "config", "nope")


def test_a_text_set_stops_at_its_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(hashset, "MAX_TEXT_HASHES", 2)
    path = tmp_path / "many.txt"
    path.write_text("".join(hashlib.md5(bytes([n])).hexdigest() + "\n" for n in range(5)), encoding="utf-8")
    found = hashset.load("many", "known-bad", str(path))
    assert len(found.hashes["md5"]) == 2 and "only the first 2 hashes loaded" in found.notes[0]


def test_the_api_names_registered_sets_only(volume, tmp_path, server, capsysbinary):  # noqa: F811
    """The API takes the names of registered sets, never a path on this computer: a set_files field is ignored."""
    from cdexp.gui import analysis
    from cdexp.gui.state import ApiError

    image, contents = volume
    listed = tmp_path / "bad.sha256"
    listed.write_text(hashlib.sha256(contents["owned.txt"]).hexdigest() + "  owned.txt\n", encoding="utf-8")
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


def _rds(tmp_path, not_null=True):
    """A database in NIST's RDS v3 layout (its schema.sql: FILE's primary key leads with sha256, nothing else indexed)."""
    import sqlite3

    path = tmp_path / ("rds.db" if not_null else "loose.db")
    con = sqlite3.connect(path)
    nn = "NOT NULL" if not_null else ""
    con.execute(f"CREATE TABLE FILE (sha256 VARCHAR {nn}, sha1 VARCHAR {nn}, md5 VARCHAR {nn}, crc32 VARCHAR, "
                f"file_name VARCHAR, file_size INTEGER, package_id INTEGER, "
                f"CONSTRAINT PK PRIMARY KEY (sha256, sha1, md5, crc32, file_name, file_size, package_id))")
    con.execute("INSERT INTO FILE VALUES (?, ?, ?, '0', 'color.png', 15165, 1)",
                ("00000157B542E85FA221E6AA58E88E62EAF8D05E5B6B563A1EFBCE9DD65D56E9",
                 "FB4686BE2C0F6809078EA09C3F9AE166FD6BB2E0", "4BF551832B45331C02EE3E825ABF8735"))
    con.execute("INSERT INTO FILE VALUES (?, ?, ?, '0', 'other', 1, 1)", ("AA" * 32, "BB" * 20, "CC" * 16))
    con.commit()
    con.close()
    return path


def test_nist_rds_v3_is_looked_up_through_its_sha256_index(tmp_path):
    """NIST's RDS v3 (checked on 2026.03.1's iOS minimal set, 35 GB, 2026-11-05) indexes sha256 only: the join had
    SQLite scan the whole table even for SHA-256 (91 s), and MD5 and SHA-1 always do. SHA-256 now goes through the
    index (1 ms there); the unindexed ones are not looked up where SHA-256 is, every row having all three: a match
    on them alone would be a collision."""
    import sqlite3

    rds = hashset.load("nsrl", "known-good", str(_rds(tmp_path)))
    assert rds.indexed == {"sha256"} and rds.every_sha256
    good = "00000157b542e85fa221e6aa58e88e62eaf8d05e5b6b563a1efbce9dd65d56e9"
    found = rds.lookup({"sha256": {good, "ab" * 32}, "md5": {"cc" * 16}, "sha1": {"fb4686be2c0f6809078ea09c3f9ae166fd6bb2e0"}})
    assert found == {("sha256", good): "color.png"}                       # the MD5 of another row alone: not a match
    assert any("md5, sha1 not looked up" in n for n in rds.notes)
    con = sqlite3.connect(tmp_path / "rds.db")
    plan = con.execute('EXPLAIN QUERY PLAN SELECT 1 FROM (SELECT ? AS h) w CROSS JOIN FILE f ON f.sha256 = w.h',
                       (good.upper(),)).fetchall()
    con.close()
    assert any("USING COVERING INDEX" in str(step) or "USING INDEX" in str(step) for step in plan)
    loose = hashset.load("loose", "known-good", str(_rds(tmp_path, not_null=False)))    # hashes may be missing
    assert not loose.every_sha256
    assert loose.lookup({"sha256": {"ab" * 32}, "md5": {"cc" * 16}}) == {("md5", "cc" * 16): "other"}


def test_a_known_bad_match_is_asked_about_before_download_and_marked(volume, tmp_path, server, capsysbinary):  # noqa: F811
    """Self-serve item 15 (the owner's decision, 2026-11-25): once a hash-set job matched a file to a known-bad set,
    a download of it is refused with 409 known_bad (naming the sets) unless confirmed, and ls and find mark it. A
    setting turns the question off; it is on in a fresh configuration, kept in CONFIG/gui/settings.json."""
    from cdexp.gui import settings

    image, contents = volume
    listed = tmp_path / "bad.sha256"
    listed.write_text(hashlib.sha256(contents["owned.txt"]).hexdigest() + "  owned.txt\n", encoding="utf-8")
    cli.main(["hashsets", "add", "bad", str(listed), "--known-bad"])
    capsysbinary.readouterr()
    assert not settings.path().exists() and server.json("GET", "/api/settings") == {
        "confirm_known_bad": True, "reuse_unversioned_reads": False,
        "viewer_max_bytes": 8 << 20}
    server.json("POST", "/api/disks", {"name": "kb", "url": str(image)}, expect=201)
    job = server.json("POST", vol_url("kb", "0", "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    ticket_url = vol_url("kb", "0", "download-ticket")
    assert server.json("POST", ticket_url, {"path": "/owned.txt"}, expect=201)["ticket"]   # before any hash-set job
    job = server.json("POST", vol_url("kb", "0", "analysis/hashset"), {"sets": ["bad"]}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    listing = {e["path"]: e for e in server.json("GET", vol_url("kb", "0", "ls", path="/"))}
    assert listing["/owned.txt"]["known_bad"] == "bad (known-bad, by sha256: owned.txt)"
    assert not any("known_bad" in e for p, e in listing.items() if p != "/owned.txt")
    response, raw = server.request("POST", ticket_url, {"path": "/owned.txt"})
    refused = json.loads(raw)
    assert response.status == 409 and refused["code"] == "known_bad" and refused["sets"].startswith("bad (")
    response, _ = server.request("GET", vol_url("kb", "0", "download", path="/owned.txt"))     # scripts too
    assert response.status == 409
    assert server.json("POST", ticket_url, {"path": "/owned.txt", "confirm_known_bad": True}, expect=201)["ticket"]
    response, raw = server.request("GET", vol_url("kb", "0", "download", path="/owned.txt", confirm_known_bad="1"))
    assert response.status == 200 and raw == contents["owned.txt"]
    assert server.json("POST", ticket_url, {"path": "/ea.txt"}, expect=201)["ticket"]          # others as before
    assert server.json("POST", "/api/settings", {"confirm_known_bad": False}) == {
        "confirm_known_bad": False, "reuse_unversioned_reads": False,
        "viewer_max_bytes": 8 << 20}
    assert json.loads(settings.path().read_text(encoding="utf-8")) == {"confirm_known_bad": False, "reuse_unversioned_reads": False,
        "viewer_max_bytes": 8 << 20}
    assert server.json("POST", ticket_url, {"path": "/owned.txt"}, expect=201)["ticket"]
    assert server.json("GET", vol_url("kb", "0", "ls", path="/"))[0] is not None                   # still marked
    for bad in ({"confirm_known_bad": "no"}, {"other": True}):
        response, _ = server.request("POST", "/api/settings", bad)
        assert response.status == 400
    settings.path().write_text("not json", encoding="utf-8")             # a damaged file: the safe default
    assert settings.load() == {"confirm_known_bad": True, "reuse_unversioned_reads": False,
        "viewer_max_bytes": 8 << 20}
    assert "known-bad-confirm" in server.json("GET", "/api/info")["features"]


def test_an_export_names_the_files_matched_to_a_known_bad_set(volume, tmp_path, server, capsysbinary):  # noqa: F811
    """An export does not ask, as a download does: it copies them, and its message, its job and the manifest say which they are."""
    import csv

    image, contents = volume
    listed = tmp_path / "bad.sha256"
    listed.write_text(hashlib.sha256(contents["owned.txt"]).hexdigest() + "  owned.txt\n", encoding="utf-8")
    cli.main(["hashsets", "add", "bad", str(listed), "--known-bad"])
    capsysbinary.readouterr()
    server.json("POST", "/api/disks", {"name": "kb", "url": str(image)}, expect=201)
    job = server.json("POST", vol_url("kb", "0", "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"

    def exported(folder):
        job = server.json("POST", vol_url("kb", "0", "export"), {"paths": ["/"], "output": str(tmp_path / folder)}, expect=202)["job"]
        done = server.wait_job(job["id"])
        manifest = (tmp_path / folder / "cdexp-manifest.csv").read_text(encoding="utf-8-sig")
        return done, {r["path"]: r["notes"] for r in csv.DictReader(manifest.splitlines())}

    done, notes = exported("before")
    assert done["known_bad_compared"] == "no"
    # how much was looked up: nothing in a known-bad set, a part, the live files, all; and a lesser job after it takes nothing away
    good = tmp_path / "good.sha256"
    good.write_text("1" * 64 + "  x\n", encoding="utf-8")
    clean = tmp_path / "clean.sha256"
    clean.write_text("2" * 64 + "  y\n", encoding="utf-8")
    cli.main(["hashsets", "add", "good", str(good), "--known-good"])
    cli.main(["hashsets", "add", "clean", str(clean), "--known-bad"])
    capsysbinary.readouterr()
    for n, (body, said, after) in enumerate((
            ({"sets": ["good"]}, "no", "no"), ({"sets": ["clean"], "path": ["/ea.txt"]}, "part", "part"),
            ({"sets": ["clean"], "max_size": 1}, "part", "part"), ({"sets": ["clean"]}, "live", "live"),
            ({"sets": ["good"]}, "no", "live"), ({"sets": ["clean"], "deleted": True}, "all", "all"))):
        job = server.json("POST", vol_url("kb", "0", "analysis/hashset"), body, expect=202)["job"]
        done = server.wait_job(job["id"])
        assert done["status"] == "done", done["message"]
        assert server.json("GET", f"/api/jobs/{job['id']}/result")["summary"]["known_bad_compared"] == said, body
        done, notes = exported(f"compared{n}")
        assert done["known_bad_compared"] == after, body
    assert done["status"] == "done" and "known_bad" not in done and "known-bad" not in done["message"] + "".join(notes.values())
    job = server.json("POST", vol_url("kb", "0", "analysis/hashset"), {"sets": ["bad"]}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    done, notes = exported("after")
    sets = "bad (known-bad, by sha256: owned.txt)"
    assert done["known_bad"] == [f"/owned.txt: {sets}"] and f"; 1 of them matched a known-bad hash set (first: /owned.txt: {sets})" in done["message"]
    assert f"matched a known-bad hash set ({sets})" in notes["/owned.txt"]
    assert not any("known-bad" in note for path, note in notes.items() if path != "/owned.txt") and "/ea.txt" in notes
    assert (tmp_path / "after" / "owned.txt").read_bytes() == contents["owned.txt"]
    assert "export-known-bad" in server.json("GET", "/api/info")["features"]
    # by what was copied: with another file at that path, the path is still asked about, and no copy is called known-bad
    server.app.note_known_bad("kb", "0", [{"path": "/ea.txt", "verdict": "known-bad", "sets": "bad", "sha256": "0" * 64}])
    done, notes = exported("other")
    assert len(done["known_bad"]) == 1 and "known-bad" not in notes["/ea.txt"]
    # and nothing is left of it when the name is another disk's
    other = tmp_path / "other.img"
    other.write_bytes(image.read_bytes())
    server.json("POST", "/api/disks", {"name": "kb", "url": str(other)}, expect=201)
    assert server.app.known_bad("kb", "0", "/owned.txt") is None and server.app._known_bad_compared == {}
    # a job that began before that, and ended after it, read the other disk
    server.app.note_known_bad("kb", "0", [{"path": "/ea.txt", "verdict": "known-bad", "sha256": "0" * 64}], "all", "b", at=server.app.times_forgotten("kb") - 1)
    assert server.app.known_bad("kb", "0", "/ea.txt") is None and server.app.known_bad_compared("kb", "0", "b") == "no"
    job = server.json("POST", vol_url("kb", "0", "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    replaced = exported("replaced")[0]
    assert "known_bad" not in replaced and replaced["known_bad_compared"] == "no"


def test_an_index_built_again_while_files_are_hashed_was_not_compared(volume, tmp_path):
    image, _ = volume
    listed = tmp_path / "bad.sha256"
    listed.write_text("2" * 64 + "  y\n", encoding="utf-8")
    session = cli.Session(SimpleNamespace(disk=str(image), volume="0"))
    first = session.index.build_id()

    def log(text):
        if text.startswith("hashing "):         # the files are listed, and none is hashed yet
            session.index.db.execute("INSERT OR REPLACE INTO meta VALUES ('build_id', 'another')")

    opts = SimpleNamespace(set_files=[("known-bad", str(listed))], sets=[], path=None, deleted=False, max_size=None, show=None)
    result = ops.run_hashset(session, opts, log)
    assert session.index.build_id() == "another" != first
    assert result.summary["known_bad_compared"] == "part" and result.summary["index_build"] == first


def test_how_much_was_compared_is_said_of_the_index_that_was_read(server):  # noqa: F811
    app = server.app
    app.note_known_bad("d", "0", [], "all", "one")
    assert [app.known_bad_compared("d", "0", b) for b in ("one", "two", None)] == ["all", "no", "no"]
    app.note_known_bad("d", "0", [], "part", "one")
    assert app.known_bad_compared("d", "0", "one") == "all"
    app.note_known_bad("d", "0", [], "part", "two")         # another index: the earlier job read what may be gone
    assert [app.known_bad_compared("d", "0", b) for b in ("one", "two")] == ["no", "part"]


@pytest.mark.parametrize("spoil,said", [
    (None, "live"),
    ("CREATE TEMP TABLE t AS SELECT * FROM entries WHERE path = '/ea.txt'; UPDATE t SET id = NULL; INSERT INTO entries SELECT * FROM t",
     "part"),           # two files with one path: one is hashed
    ("INSERT OR REPLACE INTO meta VALUES ('problems', '[\"a folder was not read\"]')", "part")])
def test_a_volume_is_not_said_to_be_compared_where_a_file_was_passed_by(volume, tmp_path, capsysbinary, spoil, said):
    image, _ = volume
    listed = tmp_path / "bad.sha256"
    listed.write_text("2" * 64 + "  y\n", encoding="utf-8")
    session = cli.Session(SimpleNamespace(disk=str(image), volume="0"))
    if spoil:
        session.index.db.executescript(spoil)
    opts = SimpleNamespace(set_files=[("known-bad", str(listed))], sets=[], path=None, deleted=False, max_size=None, show=None)
    result = ops.run_hashset(session, opts, lambda text: None)
    list(result.rows)
    assert result.summary["known_bad_compared"] == said and result.summary["index_build"] == session.index.build_id()


def test_the_settings_file_is_its_users_alone_each_time_it_is_written(monkeypatch):
    """Three platform sessions noticed that nothing asserted this (2026-12-04): the settings file holds choices that
    turn safeguards off, so it and its folder are private, the first time and each time it is rewritten, whatever
    the umask."""
    import os
    import sys

    import portable
    from cdexp.gui import settings

    old = os.umask(0) if sys.platform != "win32" else None           # the most open a process can ask for
    try:
        assert settings.save({"confirm_known_bad": False}) == {**settings.DEFAULTS, "confirm_known_bad": False}
        portable.assert_private(settings.path())
        portable.assert_private(settings.path().parent, 0o700)
        settings.save({"confirm_known_bad": True})                    # rewritten: a new file put in its place
        portable.assert_private(settings.path())
        assert not settings.path().with_suffix(".json.new").exists()
        assert settings.load() == settings.DEFAULTS
    finally:
        if old is not None:
            os.umask(old)


def test_a_weak_hash_that_its_row_pairs_with_another_sha256_is_a_conflict_not_known_good(volume, tmp_path,
                                                                                         capsysbinary):
    """The post-quantum review (2026-12-11; the owner chose the rule): a set's rows are matched whole. A row whose MD5
    equals a file's while its SHA-256 does not is another file's (a planted collision looks so): a conflict, shown,
    never set aside, in text and SQLite sets alike. A row with SHA-1 and MD5 both equal (NSRL RDS 2.x) is still
    known-good; one row of several under an MD5 that agrees whole wins over one that conflicts."""
    image, contents = volume
    data = contents["ea.txt"]
    md5, sha1, sha256 = (hashlib.new(a, data).hexdigest() for a in ("md5", "sha1", "sha256"))
    other = hashlib.sha256(b"another file").hexdigest()
    planted = tmp_path / "planted.csv"
    planted.write_text('"SHA-1","MD5","SHA256","FileName"\n' f'"","{md5.upper()}","{other.upper()}","known.bin"\n', encoding="utf-8")
    db = tmp_path / "planted.db"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE FILE (sha256 TEXT, sha1 TEXT, md5 TEXT, file_name TEXT)")
    con.execute("INSERT INTO FILE VALUES (?, NULL, ?, 'known.bin')", (other.upper(), md5.upper()))
    con.commit()
    con.close()
    for form in (planted, db):
        rows = {r["path"]: r for r in _run(capsysbinary, image, "--known-good", form, "--show", "not-known-good")}
        assert rows["/ea.txt"]["verdict"] == "conflict"
        assert "conflict: md5 equal, sha256 differ: known.bin" in rows["/ea.txt"]["sets"]
    rds2 = tmp_path / "NSRLFile.txt"
    rds2.write_text('"SHA-1","MD5","FileName"\n' f'"{sha1.upper()}","{md5.upper()}","ea.txt"\n', encoding="utf-8")
    rows = {r["path"]: r for r in _run(capsysbinary, image, "--known-good", rds2)}
    assert rows["/ea.txt"]["verdict"] == "known-good" and "by sha1: ea.txt" in rows["/ea.txt"]["sets"]
    both = tmp_path / "both.csv"
    both.write_text('"MD5","SHA256","FileName"\n' f'"{md5}","{other}","known.bin"\n' f'"{md5}","{sha256}","ea.txt"\n', encoding="utf-8")
    rows = {r["path"]: r for r in _run(capsysbinary, image, "--known-good", both)}
    assert rows["/ea.txt"]["verdict"] == "known-good"


def test_a_set_naming_sha384_is_looked_up_by_it_and_96_hex_digits_are_never_guessed(volume, tmp_path, capsysbinary):
    """SHA-384 beside SHA-256 (the owner's go-ahead, 2026-12-11): a CSV or SQLite set with a column named sha384
    (as a cdexp manifest has) is looked up by it; a plain list of 96-hex-digit lines is not read as SHA-384, since
    SHA3-384 has the same length."""
    image, contents = volume
    data = contents["ea.txt"]
    sha384 = hashlib.sha384(data).hexdigest()
    named = tmp_path / "named.csv"
    named.write_text('"SHA384","FileName"\n' f'"{sha384.upper()}","ea.txt"\n', encoding="utf-8")
    rows = {r["path"]: r for r in _run(capsysbinary, image, "--known-good", named, "--show", "all")}
    assert rows["/ea.txt"]["verdict"] == "known-good" and "by sha384: ea.txt" in rows["/ea.txt"]["sets"]
    assert rows["/ea.txt"]["sha384"] == sha384
    other = tmp_path / "other.csv"
    other.write_text('"SHA384","FileName"\n' f'"{hashlib.sha384(b"x").hexdigest()}","x"\n', encoding="utf-8")
    db = tmp_path / "s.db"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE t (sha384 TEXT, sha256 TEXT, file_name TEXT)")
    con.execute("INSERT INTO t VALUES (?, ?, 'ea.txt')", ("ab" * 48, hashlib.sha256(data).hexdigest()))
    con.commit()
    con.close()
    rows = {r["path"]: r for r in _run(capsysbinary, image, "--known-good", db)}
    assert rows["/ea.txt"]["verdict"] == "conflict" and "sha256 equal, sha384 differ" in rows["/ea.txt"]["sets"]
    plain = tmp_path / "plain.txt"
    plain.write_text(sha384 + "  ea.txt\n", encoding="utf-8")
    with pytest.raises(hashset.HashSetError, match="no MD5, SHA-1 or SHA-256 hashes found"):
        hashset.load("plain", "known-good", str(plain))


def test_the_engineering_reviews_d1002_three_cases(tmp_path):
    """The engineering review's D-1002 (2026-12-15):
    - a SQLite set keeping its hashes as BLOBs loaded, and matched nothing (text never equals a BLOB); and a Postgres
      import of it dropped every hash;
    - a comment line before a CSV header made the header a data line, so the set failed to load;
    - timeline --fractions wrote -0.5 s as -1.5 (divmod floors), a pre-1970 time a second off."""
    from cdexp import hashset_pg, ops

    digest = hashlib.sha256(b"known bad").hexdigest()
    md5 = hashlib.md5(b"known bad").hexdigest()
    path = tmp_path / "blobs.sqlite"
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE FILE (sha256 BLOB, md5 BLOB, file_name TEXT)")
        db.execute("INSERT INTO FILE VALUES (?, ?, ?)", (bytes.fromhex(digest), bytes.fromhex(md5), "bad.exe"))
    db.close()
    found = hashset.load("blobs", "known-bad", str(path))
    rows = found.rows_for({"sha256": {digest}})
    assert rows[("sha256", digest)][0][0] == "bad.exe" and rows[("sha256", digest)][0][1]["md5"] == md5
    assert found.rows_for({"md5": {md5}})
    imported = list(hashset_pg._rows(str(path), lambda message: None))
    assert imported[0][0] == bytes.fromhex(digest) and imported[0][2] == bytes.fromhex(md5)

    listing = tmp_path / "commented.csv"
    listing.write_text(f"# exported 2026-12-15\n\nsha256,name\n{digest},bad.exe\n", encoding="utf-8")
    assert hashset.load("commented", "known-bad", str(listing)).rows_for({"sha256": {digest}})

    assert ops.seconds_with_fraction(-500_000_000) == "-0.5"
    assert ops.seconds_with_fraction(-1_250_000_000) == "-1.25"
    assert ops.seconds_with_fraction(-2_000_000_000) == -2
    assert ops.seconds_with_fraction(1_500_000_000) == "1.5" and ops.seconds_with_fraction(3_000_000_000) == 3


def test_the_marks_of_a_saved_disk_outlast_the_server(volume, tmp_path, server, capsysbinary, monkeypatch):  # noqa: F811
    """After a restart the GUI showed such a file with no question, until the hash sets were run again."""
    from cdexp import knownbad
    from cdexp.gui.server import App

    image, contents = volume
    sha256 = hashlib.sha256(contents["owned.txt"]).hexdigest()
    listed = tmp_path / "bad.sha256"
    listed.write_text(sha256 + "  owned.txt\n", encoding="utf-8")
    cli.main(["hashsets", "add", "bad", str(listed), "--known-bad"])
    server.json("POST", "/api/disks", {"name": "kb", "url": str(image)}, expect=201)
    job = server.json("POST", vol_url("kb", "0", "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    job = server.json("POST", vol_url("kb", "0", "analysis/hashset"), {"sets": ["bad"]}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    build = server.app._known_bad_compared["kb", "0"][0]
    sets = "bad (known-bad, by sha256: owned.txt)"

    def restarted():
        app = App()
        return app, app.known_bad("kb", "0", "/owned.txt")

    later, said = restarted()
    assert said == sets and later.known_bad_contents("kb", "0", sha256) == sets and later.known_bad("kb", "0", "/ea.txt") is None
    assert later.known_bad_compared("kb", "0", build) == "live" and later.known_bad_compared("kb", "0", "another") == "no"
    assert App().mark_known_bad("kb", "0", [{"path": "/owned.txt"}]) == [{"path": "/owned.txt", "known_bad": sets}]
    assert App().known_bad_contents("kb", "0", sha256) == sets and App().known_bad_compared("kb", "0", build) == "live"
    with pytest.raises(Exception, match="confirm to see it"):
        App().refuse_known_bad_copy("kb", "carved.jpg", sha256, False)
    # what it adds is beside what was kept, and so is what another server kept since
    other = App()
    assert other.note_known_bad("kb", "1", [{"path": "/b\udcff", "verdict": "known-bad", "sets": "s", "sha256": "0" * 64}], "all", "b") is None
    assert later.note_known_bad("kb", "0", [{"path": "/c", "verdict": "known-bad", "sets": "s", "sha256": "1" * 64}], "part", build) is None
    assert restarted()[1] == sets and App().known_bad("kb", "1", "/b\udcff") == "s" == App().known_bad("kb", "0", "/c")
    assert App().known_bad_compared("kb", "0", build) == "live"
    kept, = (cli.CONFIG / "known-bad").glob("*.json")
    assert str(image) not in kept.read_text(encoding="utf-8")
    # one that cannot be written is told, and the marks hold while this server runs
    with monkeypatch.context() as patch:
        patch.setattr(knownbad, "keep", lambda *_: (_ for _ in ()).throw(OSError(28, "No space left on device")))
        assert "No space left on device" in later.note_known_bad("kb", "0", [], "all", build)
    # a damaged file is not taken for none: each file is asked about, and the file is not written over
    whole = kept.read_text(encoding="utf-8")
    for damaged in ("", "{", "[]", "{}", whole.replace('"sets": ["', '"sets": [1, "'), whole.replace(': 0}', ': 9}'), whole.replace('"live"', '"most"')):
        assert damaged != whole
        kept.write_text(damaged, encoding="utf-8")
        app, said = restarted()
        assert said is None
        for asked in (lambda sure: app.refuse_known_bad("kb", "0", "/ea.txt", sure), lambda sure: app.refuse_known_bad_copy("kb", "c.jpg", "9" * 64, sure)):
            with pytest.raises(Exception, match="is not known: .*the file is damaged") as refused:
                asked(False)
            assert refused.value.code == "known_bad" and refused.value.extra == {"marks_unread": True}
            asked(True)
        assert "not saved (the file is damaged)" in app.note_known_bad("kb", "0", [], "all", build)
        assert kept.read_text(encoding="utf-8") == damaged
    app.forget_known_bad("kb")
    assert app.refuse_known_bad("kb", "0", "/ea.txt", False) is None and not kept.exists()
    kept.write_text(whole, encoding="utf-8")
    # one that cannot be read for a moment is read later
    app = App()
    with monkeypatch.context() as patch:
        patch.setattr(knownbad.private, "load", lambda path: (_ for _ in ()).throw(PermissionError(13, "in use")))
        with pytest.raises(Exception, match="in use"):
            app.refuse_known_bad("kb", "0", "/ea.txt", False)
    assert app.refuse_known_bad("kb", "0", "/ea.txt", False) is None and app.known_bad("kb", "0", "/owned.txt") == sets
    # the name given to another disk while no server ran, and the disk removed and added again
    cli.main(["add", "kb", str(tmp_path / "other.img")])
    assert restarted()[1] is None
    cli.main(["add", "kb", str(image)])
    assert restarted()[1] == sets
    # a new access link for the same blob
    cli.main(["add", "web", "https://example.org/disk.vhd?sig=one"])
    App().note_known_bad("web", "0", [{"path": "/c", "verdict": "known-bad", "sets": "s", "sha256": "1" * 64}], "all", "b")
    cli.main(["add", "web", "https://example.org/disk.vhd?sig=two"])
    assert App().known_bad("web", "0", "/c") == "s"
    app = App()
    at = app.times_forgotten("web")
    app.add_disk({"name": "web", "url": "https://example.org/disk.vhd?sig=three"})
    assert app.known_bad("web", "0", "/c") == "s" and app.times_forgotten("web") == at and App().known_bad("web", "0", "/c") == "s"
    app.add_disk({"name": "web", "url": "https://example.org/other.vhd?sig=three"})
    assert app.known_bad("web", "0", "/c") is None and app.times_forgotten("web") == at + 1
    # a link in a file that is away: not taken for another disk
    link = tmp_path / "link"
    link.write_text("https://example.org/disk.vhd?sig=four", encoding="utf-8")
    cli.main(["add", "web", f"@{link}"])
    assert App().known_bad("web", "0", "/c") == "s"
    link.rename(tmp_path / "away")
    app = App()
    with pytest.raises(Exception, match="cannot be told now"):
        app.refuse_known_bad("web", "0", "/d", False)
    # what a job finds meanwhile is said to be not saved, holds, and is joined with what was kept once that can be read
    assert "not saved" in app.note_known_bad("web", "0", [{"path": "/d", "verdict": "known-bad", "sets": "t", "sha256": "2" * 64}], "part", "b")
    (tmp_path / "away").rename(link)
    for one in (app, App()):
        assert (one.known_bad("web", "0", "/c"), one.known_bad("web", "0", "/d"), one.known_bad_contents("web", "0", "2" * 64)) == ("s", "t", "t")
        assert one.known_bad_compared("web", "0", "b") == "all" and one.refuse_known_bad("web", "0", "/e", False) is None
    cli.main(["remove", "web"])
    cli.main(["remove", "kb"])
    assert not kept.exists()
    # a disk that is open in memory only is written nowhere
    app = App()
    app.library.transient["inner"] = str(image)
    app.note_known_bad("inner", "0", [{"path": "/c", "verdict": "known-bad", "sha256": "1" * 64}], "all", "b")
    assert app.known_bad("inner", "0", "/c") and not list((cli.CONFIG / "known-bad").glob("*.json"))


def test_a_job_says_when_the_marks_could_not_be_saved(volume, tmp_path, server, capsysbinary, monkeypatch):  # noqa: F811
    from cdexp import knownbad

    image, contents = volume
    listed = tmp_path / "bad.sha256"
    listed.write_text(hashlib.sha256(contents["owned.txt"]).hexdigest() + "  owned.txt\n", encoding="utf-8")
    cli.main(["hashsets", "add", "bad", str(listed), "--known-bad"])
    server.json("POST", "/api/disks", {"name": "kb", "url": str(image)}, expect=201)
    job = server.json("POST", vol_url("kb", "0", "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    with monkeypatch.context() as patch:
        patch.setattr(knownbad, "keep", lambda *_: (_ for _ in ()).throw(OSError(28, "No space left on device")))
        job = server.json("POST", vol_url("kb", "0", "analysis/hashset"), {"sets": ["bad"]}, expect=202)["job"]
        done = server.wait_job(job["id"])
    assert done["status"] == "done" and "the known-bad marks were not saved (No space left on device)" in done["message"]


def test_two_servers_that_keep_marks_at_once_lose_none(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor

    from cdexp import knownbad

    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    cli.main(["add", "kb", str(tmp_path / "a.img")])
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda n: knownbad.keep("kb", str(n), knownbad.Marks("b", "all", {f"/{n}": "s"}, {}), knownbad.evidence("kb")), range(40)))
    assert set(knownbad.recall("kb")) == {str(n) for n in range(40)}


def test_marks_of_another_index_build_say_nothing_of_how_much_was_looked_up():
    from cdexp.knownbad import Marks, joined

    before = Marks("one", "all", {"/a": "s"}, {"1": "s"})
    assert joined(before, Marks("two", "part", {"/b": "t"}, {})) == Marks("two", "part", {"/a": "s", "/b": "t"}, {"1": "s"})
    assert joined(before, Marks("one", "part", {}, {})) == before


def test_marks_are_not_kept_for_another_disk_that_got_the_name_while_the_gui_ran(tmp_path, monkeypatch):
    """`cdexp add` in a terminal: what the GUI held of the earlier disk was then written as the new one's."""
    from cdexp import knownbad
    from cdexp.gui.server import App

    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    row = {"path": "/a", "verdict": "known-bad", "sets": "s", "sha256": "1" * 64}
    cli.main(["add", "kb", str(tmp_path / "one.img")])
    app = App()
    app.note_known_bad("kb", "0", [row], "all", "b")
    first = knownbad.evidence("kb")
    at = app.times_forgotten("kb")
    cli.main(["add", "kb", str(tmp_path / "two.img")])
    assert app.known_bad("kb", "0", "/a") is None and app.mark_known_bad("kb", "0", [{"path": "/a"}]) == [{"path": "/a"}]
    # a job that began on the first disk, and one of the second
    assert app.note_known_bad("kb", "0", [row], "all", "b", at) is None and app.known_bad("kb", "0", "/a") is None
    assert app.note_known_bad("kb", "0", [{**row, "path": "/z"}], "all", "b", app.times_forgotten("kb")) is None
    assert knownbad.recall("kb")["0"].files == {"/z": "s"}
    with pytest.raises(knownbad.Unread, match="given to another one"):
        knownbad.keep("kb", "0", knownbad.Marks("b", "all", {"/a": "s"}, {}), first)
    # a job that is the first to ask, and the name given away while it ran
    app = App()
    at = app.times_forgotten("kb")
    cli.main(["remove", "kb"])
    cli.main(["add", "kb", str(tmp_path / "three.img")])
    assert app.note_known_bad("kb", "0", [row], "all", "b", at) is None and app.known_bad("kb", "0", "/a") is None and knownbad.recall("kb") == {}


def test_the_commands_known_bad_files_are_marked_in_the_gui(volume, tmp_path, server, capsysbinary, monkeypatch):  # noqa: F811
    """Only the GUI's own job marked them: a file that `cdexp hashset` had just named was then shown there with no question."""
    from cdexp import knownbad

    image, contents = volume
    listed = tmp_path / "bad.sha256"
    listed.write_text(hashlib.sha256(contents["owned.txt"]).hexdigest() + "  owned.txt\n", encoding="utf-8")
    cli.main(["add", "kb", str(image)])
    cli.main(["index", "kb"])
    app = server.app
    assert app.known_bad("kb", "0", "/owned.txt") is None           # asked before, so that what comes later is seen while it runs
    capsysbinary.readouterr()
    cli.main(["hashset", "kb", "-v", "0", "--known-bad", str(listed)])
    said = capsysbinary.readouterr()
    assert b"/owned.txt" in said.out and b"1 known-bad file(s) are marked for the GUI" in said.err
    sets = app.known_bad("kb", "0", "/owned.txt")
    assert sets and "owned.txt" in sets and app.known_bad("kb", "0", "/ea.txt") is None
    assert knownbad.recall("kb")["0"].compared == "live"
    # two servers that know of more than the file does not write in turn for ever
    app.note_known_bad("kb", "0", [{"path": "/b", "verdict": "known-bad", "sets": "s", "sha256": "0" * 64}])
    written = []
    monkeypatch.setattr(knownbad, "keep", lambda *args, keep=knownbad.keep: written.append(1) or keep(*args))
    from cdexp.gui.server import App
    other = App()
    for one in (other, app, other, app):
        assert one.known_bad("kb", "0", "/b") == "s" and one.known_bad("kb", "0", "/owned.txt") == sets
    assert written == []
    # where they cannot be kept the command says so, and gives its rows all the same
    with monkeypatch.context() as patch:
        patch.setattr(knownbad, "keep", lambda *_: (_ for _ in ()).throw(OSError(28, "No space left on device")))
        cli.main(["hashset", "kb", "-v", "0", "--known-bad", str(listed)])
    said = capsysbinary.readouterr()
    assert b"/owned.txt" in said.out and b"not marked for the GUI: No space left on device" in said.err
    # removed and added again in a terminal: that clears the marks of a server that runs, too
    cli.main(["remove", "kb"])
    cli.main(["add", "kb", str(image)])
    assert app.known_bad("kb", "0", "/owned.txt") is None and knownbad.recall("kb") == {}
    # a disk that is not saved
    capsysbinary.readouterr()
    cli.main(["hashset", str(image), "-v", "0", "--known-bad", str(listed)])
    assert b"marked for the GUI" not in capsysbinary.readouterr().err and not list((cli.CONFIG / "known-bad").glob("*.json"))


@pytest.mark.parametrize("late", [False, True])
def test_marks_written_just_before_the_gui_writes_its_own_are_read(tmp_path, monkeypatch, late):
    """The GUI took the file that it wrote as read: what `cdexp hashset` had put there a moment before was in it, and not in the GUI, which
    then showed that file with no question (the commit's security review, 2026-12-31)."""
    from cdexp import knownbad
    from cdexp.gui.server import App

    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    cli.main(["add", "kb", str(tmp_path / "one.img")])
    source, keep, recall, app = knownbad.evidence("kb"), knownbad.keep, knownbad.recall, App()
    mine = [{"path": "/mine", "verdict": "known-bad", "sets": "s", "sha256": "1" * 64}]

    def other(label, path):
        keep("kb", label, knownbad.Marks("b", "all", {path: "s"}, {}), source)

    def after_another(*args):
        monkeypatch.setattr(knownbad, "keep", keep)
        other("0", "/command")
        other("1", "/second")
        return keep(*args)

    def read_before_another(name):
        monkeypatch.setattr(knownbad, "recall", recall)
        read = recall(name)
        other("0", "/command")
        other("1", "/second")
        return read

    if late:            # its own marks were found while the kept ones could not be read
        with monkeypatch.context() as patch:
            patch.setattr(knownbad, "recall", lambda name: (_ for _ in ()).throw(knownbad.Unread("busy", lasting=False)))
            assert "were not saved" in app.note_known_bad("kb", "0", mine, "all", "b")
        monkeypatch.setattr(knownbad, "recall", read_before_another)
        app.known_bad("kb", "0", "/mine")
    else:
        assert app.known_bad("kb", "0", "/mine") is None
        monkeypatch.setattr(knownbad, "keep", after_another)
        assert app.note_known_bad("kb", "0", mine, "all", "b") is None
    assert knownbad.keep is keep and knownbad.recall is recall          # (the other process did write in between)
    assert [app.known_bad("kb", *one) for one in (("0", "/command"), ("1", "/second"), ("0", "/mine"))] == ["s"] * 3
    assert knownbad.recall("kb")["0"].files == {"/command": "s", "/mine": "s"}


def test_two_processes_that_read_different_indexes_of_a_disk_do_not_write_in_turn(tmp_path, monkeypatch):
    """Each put its own index build back over the other's, at every look at a file."""
    from cdexp import knownbad
    from cdexp.gui.server import App

    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    cli.main(["add", "kb", str(tmp_path / "one.img")])
    one, two = App(), App()
    for app, build, path in ((one, "b", "/one"), (two, "c", "/two")):
        assert app.note_known_bad("kb", "0", [{"path": path, "verdict": "known-bad", "sets": "s", "sha256": "1" * 64}], "all", build) is None
    written = []
    monkeypatch.setattr(knownbad, "keep", lambda *args, keep=knownbad.keep: written.append(1) or keep(*args))
    for app in (one, two) * 3:
        assert app.known_bad("kb", "0", "/one") == app.known_bad("kb", "0", "/two") == "s"
        assert (app.known_bad_compared("kb", "0", "c"), app.known_bad_compared("kb", "0", "b")) == ("all", "no")
    assert written == [] and knownbad.recall("kb")["0"].build == "c"


@pytest.mark.parametrize("fault", ["output", "rows"])
def test_the_marks_are_kept_where_the_commands_output_ends_early(volume, tmp_path, capsysbinary, monkeypatch, fault):
    """`cdexp hashset ... | head`: no mark was kept of any file (the commit's security review, 2026-12-31). Where the rows themselves fail,
    those seen are kept, and the volume does not count as wholly looked up."""
    from cdexp import knownbad, ops

    image, contents = volume
    listed = tmp_path / "bad.sha256"
    listed.write_text("".join(hashlib.sha256(contents[name]).hexdigest() + "\n" for name in ("owned.txt", "ea.txt")), encoding="utf-8")
    cli.main(["add", "kb", str(image)])
    cli.main(["index", "kb"])

    def emit(result, *_):
        next(iter(result.rows))
        raise BrokenPipeError

    run = ops.run_hashset

    def failing(*args):
        result = run(*args)
        result.rows = (row if n == 0 else 1 // 0 for n, row in enumerate(result.rows))
        return result

    if fault == "output":
        monkeypatch.setattr(cli, "_emit", emit)
    else:
        monkeypatch.setattr(ops, "run_hashset", failing)
    args = cli.argparse.Namespace(disk="kb", volume="0", known_good=[], known_bad=[str(listed)], sets=[], path=[], show="known-bad", deleted=False,
                                  max_size=None, format="csv", output=None)
    with pytest.raises(BrokenPipeError if fault == "output" else ZeroDivisionError):
        cli.cmd_hashset(args)
    kept = knownbad.recall("kb")["0"]
    assert (len(kept.files), kept.compared) == ((2, "live") if fault == "output" else (1, "part"))
