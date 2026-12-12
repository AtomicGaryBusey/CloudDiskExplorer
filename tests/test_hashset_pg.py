"""Hash sets in PostgreSQL (cdexp/hashset_pg.py; `cdexp hashsets import`). The tests that need a database run when
CDEXP_TEST_POSTGRES names one (postgresql://USER@HOST:PORT/DATABASE, its password in PGPASSWORD or ~/.pgpass), e.g. a
throwaway `docker run postgres:17`; the URL checks always run."""

import os
import sqlite3

import pytest

from cdexp import cli, hashset, hashset_pg

SERVER = os.environ.get("CDEXP_TEST_POSTGRES")
needs_server = pytest.mark.skipif(not SERVER, reason="CDEXP_TEST_POSTGRES names no database")
GOOD = "00000157b542e85fa221e6aa58e88e62eaf8d05e5b6b563a1efbce9dd65d56e9"


def test_a_url_with_a_password_or_an_odd_table_is_refused():
    assert hashset_pg.parse("postgresql://cdexp@db.example:5432/hashsets#nsrl_ios") == (
        "postgresql://cdexp@db.example:5432/hashsets", "nsrl_ios")
    for url, said in (("postgresql://cdexp:secret@db/h#t", "holds a password"),
                      ("postgresql://cdexp@db/h?password=secret#t", "holds a password"),
                      ("postgresql://cdexp@db/h", "name the table"),
                      ('postgresql://cdexp@db/h#t"; DROP TABLE x', "name the table"),
                      ("mysql://db/h#t", "postgresql://")):
        with pytest.raises(hashset.HashSetError, match=said):
            hashset_pg.parse(url)
    with pytest.raises(hashset.HashSetError, match="holds a password"):     # before anything is copied or stored
        hashset.load("x", "known-good", "postgresql://cdexp:secret@127.0.0.1:1/h#t")


def _rds(path):
    """NIST's RDS v3 layout: FILE, upper-case hex, every hash NOT NULL, sha256 leading the primary key."""
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE FILE (sha256 VARCHAR NOT NULL, sha1 VARCHAR NOT NULL, md5 VARCHAR NOT NULL, crc32 "
                "VARCHAR NOT NULL, file_name VARCHAR NOT NULL, file_size INTEGER NOT NULL, package_id INTEGER NOT "
                "NULL, CONSTRAINT PK PRIMARY KEY (sha256, sha1, md5, crc32, file_name, file_size, package_id))")
    con.execute("INSERT INTO FILE VALUES (?, 'FB4686BE2C0F6809078EA09C3F9AE166FD6BB2E0', "
                "'4BF551832B45331C02EE3E825ABF8735', '0', 'color.png', 15165, 1)", (GOOD.upper(),))
    con.execute("INSERT INTO FILE VALUES (?, ?, ?, '0', 'it''s \"quoted\"', 1, 1)", ("AA" * 32, "BB" * 20, "CC" * 16))
    con.execute("INSERT INTO FILE VALUES (?, 'FB4686BE2C0F6809078EA09C3F9AE166FD6BB2E0', "     # the same file, another
                "'4BF551832B45331C02EE3E825ABF8735', '0', 'color.png', 15165, 2)", (GOOD.upper(),))   # package
    con.commit()
    con.close()
    return path


@pytest.fixture
def pg_url(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    table = f"t{os.getpid()}_{abs(hash(str(tmp_path))) % 10**8}"
    yield f"{SERVER}#{table}"
    import psycopg

    with psycopg.connect(SERVER, autocommit=True) as con:
        con.execute(f'DROP TABLE IF EXISTS "{table}"')


@needs_server
def test_an_rds_set_imported_and_looked_up(tmp_path, pg_url, capsys):
    source = _rds(tmp_path / "rds.db")
    cli.main(["hashsets", "import", "nsrl", str(source), pg_url, "--known-good"])
    out = capsys.readouterr().out
    assert out.startswith("imported 2 rows; registered nsrl (known-good): Postgres table")   # 3 rows, 2 hashes
    import psycopg

    table = pg_url.rsplit("#", 1)[1]
    with psycopg.connect(SERVER) as con:                                  # bytes, and only sha256 indexed
        types = dict(con.execute("SELECT column_name, data_type FROM information_schema.columns WHERE table_name = %s",
                                 (table,)).fetchall())
        indexed = {r[0] for r in con.execute("SELECT indexdef FROM pg_indexes WHERE tablename = %s", (table,))}
    assert types["sha256"] == types["md5"] == "bytea" and len(indexed) == 1 and "(sha256)" in next(iter(indexed))
    assert hashset.registry(cli.CONFIG)["nsrl"]["path"] == pg_url                 # the URL, never a password
    found = hashset.named(cli.CONFIG, "nsrl")
    assert found.every_sha256 and set(found.columns) == {"sha256", "sha1", "md5", "sha384"}
    hits = found.lookup({"sha256": {GOOD, "ab" * 32}, "md5": {"cc" * 16}})
    assert hits == {("sha256", GOOD): "color.png"}                          # MD5 alone: a collision, not looked up
    assert any("md5 not looked up" in n for n in found.notes)
    with pytest.raises(SystemExit, match="is there already"):
        cli.main(["hashsets", "import", "nsrl", str(source), pg_url, "--known-good"])
    cli.main(["hashsets", "import", "nsrl", str(source), pg_url, "--known-good", "--replace"])
    assert "imported 2 rows" in capsys.readouterr().out


@needs_server
def test_a_list_with_md5s_only_is_looked_up_by_md5(tmp_path, pg_url):
    source = tmp_path / "bad.txt"
    source.write_text(f"{'cc' * 16}  evil.exe\n# a comment\n{'dd' * 16}  other.dll\n", encoding="utf-8")
    copied = hashset_pg.import_set(str(source), pg_url)
    assert copied == 2
    found = hashset.load("bad", "known-bad", pg_url)
    assert found.indexed == {"sha256", "sha1", "md5", "sha384"}              # rows with no SHA-256: all indexed
    assert not found.every_sha256                                              # no SHA-256 there: MD5 is looked up
    assert found.lookup({"sha256": {GOOD}, "md5": {"cc" * 16, "ee" * 16}}) == {("md5", "cc" * 16): "evil.exe"}


@needs_server
def test_a_postgres_lookup_gives_each_rows_other_hashes(tmp_path, pg_url):
    """The post-quantum review (2026-12-11): a set's rows are matched whole. Where an MD5 is looked up (not every row
    has a SHA-256), the row's SHA-256 comes with it, so a file with that MD5 and another SHA-256 is a conflict."""
    source = tmp_path / "mixed.csv"
    source.write_text('"MD5","SHA256","FileName"\n' f'"{"cc" * 16}","{"ab" * 32}","known.bin"\n'
                      f'"{"dd" * 16}","","weak.bin"\n', encoding="utf-8")
    hashset_pg.import_set(str(source), pg_url)
    found = hashset.load("mixed", "known-good", pg_url)
    assert not found.every_sha256
    rows = found.rows_for({"sha256": {GOOD}, "md5": {"cc" * 16, "dd" * 16}})
    assert rows[("md5", "cc" * 16)] == [("known.bin", {"md5": "cc" * 16, "sha256": "ab" * 32})]
    assert rows[("md5", "dd" * 16)] == [("weak.bin", {"md5": "dd" * 16})]


@needs_server
def test_the_hashset_analysis_reads_a_postgres_set(tmp_path, pg_url, capsys):
    import gzip
    from pathlib import Path

    image = tmp_path / "ext4.img"
    image.write_bytes(gzip.decompress((Path(__file__).parent / "fixtures" / "linux-ext4.img.gz").read_bytes()))
    cli.main(["cat", str(image), "/home/alice/notes.txt"])
    import hashlib

    digest = hashlib.sha256(capsys.readouterr().out.encode()).hexdigest()
    source = tmp_path / "known.txt"
    source.write_text(f"{digest}  notes.txt\n", encoding="utf-8")
    cli.main(["hashsets", "import", "mine", str(source), pg_url, "--known-good"])
    capsys.readouterr()
    cli.main(["hashset", str(image), "--set", "mine", "--show", "all", "--format", "json"])
    rows = [__import__("json").loads(line) for line in capsys.readouterr().out.splitlines()]
    notes = next(r for r in rows if r["path"] == "/home/alice/notes.txt")
    assert notes["verdict"] == "known-good" and "mine" in notes["sets"]


@needs_server
def test_a_source_with_no_hashes_imports_nothing(tmp_path, pg_url):
    import psycopg

    empty = tmp_path / "empty.txt"
    empty.write_text("# nothing here\n", encoding="utf-8")
    with pytest.raises(hashset.HashSetError, match="no MD5, SHA-1, SHA-256 or SHA-384 hashes found"):
        hashset_pg.import_set(str(empty), pg_url)
    with psycopg.connect(SERVER) as con:                                   # the table was not left behind
        assert con.execute("SELECT to_regclass(%s)", (pg_url.rsplit("#", 1)[1],)).fetchone()[0] is None


def test_a_url_is_checked_before_the_driver_is_loaded_and_a_missing_libpq_is_said(monkeypatch):
    """Windows on Arm has no psycopg-binary wheel, so psycopg there has no libpq unless PostgreSQL's is on the PATH:
    importing it raises ImportError ("no pq wrapper available"). A URL holding a password is still refused for that
    reason first, and otherwise the missing driver is said as a HashSetError, not a traceback."""
    import builtins

    real = builtins.__import__

    def no_libpq(name, *args, **kwargs):
        if name == "psycopg" or name.startswith("psycopg."):
            raise ImportError("no pq wrapper available")
        return real(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", no_libpq)
    with pytest.raises(hashset.HashSetError, match="holds a password"):
        hashset.load("x", "known-good", "postgresql://cdexp:secret@127.0.0.1:1/h#t")
    with pytest.raises(hashset.HashSetError, match="need psycopg and libpq.*no pq wrapper available"):
        hashset.load("x", "known-good", "postgresql://cdexp@127.0.0.1:1/h#t")


@needs_server
def test_sha384_is_imported_and_matched_whole_in_a_postgres_set(tmp_path, pg_url):
    """The owner's decision (2026-12-12): Postgres sets hold SHA-384 too, from a column that names it, matched whole as
    the other hashes are: a row's SHA-384 comes with its SHA-256, and a SHA-384-only row is looked up by it."""
    source = tmp_path / "strong.csv"
    source.write_text('"SHA256","SHA384","FileName"\n' f'"{"ab" * 32}","{"cd" * 48}","known.bin"\n'
                      f'"","{"ef" * 48}","only384.bin"\n', encoding="utf-8")
    assert hashset_pg.import_set(str(source), pg_url) == 2
    found = hashset.load("strong", "known-good", pg_url)
    assert "sha384" in found.columns and not found.every_sha256
    rows = found.rows_for({"sha256": {"ab" * 32}, "sha384": {"cd" * 48, "ef" * 48}})
    assert rows[("sha256", "ab" * 32)] == [("known.bin", {"sha256": "ab" * 32, "sha384": "cd" * 48})]
    assert rows[("sha384", "ef" * 48)] == [("only384.bin", {"sha384": "ef" * 48})]


def test_a_text_sets_sha384_column_reaches_the_postgres_rows(tmp_path):
    """No server needed: the rows an import copies carry a named SHA-384 column, in HASH_COLUMNS order, and never take
    96 hex digits from an unnamed column as one (SHA-384 and SHA3-384 alike)."""
    named = tmp_path / "named.csv"
    named.write_text('"SHA256","SHA384","FileName"\n' f'"{"ab" * 32}","{"cd" * 48}","known.bin"\n', encoding="utf-8")
    assert list(hashset_pg._rows(str(named), print)) == [
        (bytes.fromhex("ab" * 32), None, None, bytes.fromhex("cd" * 48), "known.bin")]
    bare = tmp_path / "bare.txt"
    bare.write_text("cd" * 48 + "\n", encoding="utf-8")
    assert list(hashset_pg._rows(str(bare), print)) == []


@needs_server
def test_a_table_an_older_build_imported_is_read_without_sha384(pg_url):
    """A table made before 2026-12-12 has no sha384 column: it loads with its three hashes and is looked up as before."""
    import psycopg

    table = pg_url.rsplit("#", 1)[1]
    with psycopg.connect(SERVER, autocommit=True) as con:
        con.execute(f'CREATE TABLE "{table}" (sha256 bytea, sha1 bytea, md5 bytea, file_name text)')
        con.execute(f'INSERT INTO "{table}" VALUES (%s, NULL, NULL, %s)', (bytes.fromhex("ab" * 32), "old.bin"))
    found = hashset.load("old", "known-good", pg_url)
    assert set(found.columns) == {"sha256", "sha1", "md5"} and found.every_sha256
    assert found.rows_for({"sha256": {"ab" * 32}})[("sha256", "ab" * 32)] == [("old.bin", {"sha256": "ab" * 32})]
