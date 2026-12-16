"""Hash sets in PostgreSQL: one set shared by several machines or agents (TODO's shared backend; the owner agreed on
2026-10-24 to files first, with the backend kept swappable behind HashSet.lookup, and chose on 2026-11-05 that cdexp
imports the sets and then reads them).

A set is named by a URL, `postgresql://USER@HOST:PORT/DATABASE#TABLE`. The URL never holds a password: one there is
refused, so none reaches cdexp's config (hashsets.json) or a message; the password comes the way PostgreSQL's own
tools take it (~/.pgpass, PGPASSWORD, PGPASSFILE). `import_set` copies a hash set file (NSRL RDS v3's SQLite, a CSV,
a plain list) into the table, each hash as its bytes (bytea: half the room of hex text), and an RDS set's rows once
per SHA-256 (NIST lists a file once per package: the iOS minimal set's 94 million rows are 32.6 million hashes); it
indexes sha256, and md5, sha1 and sha384 only where a row has no SHA-256 (else they are not looked up); `load` and `lookup` read it, every query
parameterized and the table name quoted by the driver (psycopg's sql.Identifier). Needs psycopg (the [postgres]
extra)."""

from __future__ import annotations

import re
from urllib.parse import urlsplit, urlunsplit

from .hashset import ALGORITHMS, NAMED_ONLY, HashSet, HashSetError, SQLITE_MAGIC, text_entries

TABLE = re.compile(r"[a-z_][a-z0-9_]{0,62}")
# sha384 since 2026-12-12 (the owner's decision): a table imported before has no such column and is read as it was
HASH_COLUMNS = ("sha256", "sha1", "md5", "sha384")
IMPORT_BATCH = 50_000           # rows copied at a time (progress is logged per batch)
CONNECT_SECONDS = 10


def parse(url: str) -> tuple[str, str]:
    """(the connection URL, without its #fragment, and the table) of a set's URL; HashSetError when it holds a
    password or its table is not a plain lower-case name."""
    parts = urlsplit(url)
    if parts.scheme not in ("postgresql", "postgres"):
        raise HashSetError(f"a Postgres hash set is named postgresql://USER@HOST:PORT/DATABASE#TABLE")
    if parts.password is not None or re.search(r"(?i)(^|&)password=", parts.query):
        raise HashSetError("the URL holds a password: leave it out, and give it as PostgreSQL's tools take it "
                           "(~/.pgpass, or PGPASSWORD): it is not kept in cdexp's config")
    table = parts.fragment
    if not TABLE.fullmatch(table or ""):
        raise HashSetError("name the table after # in the URL: lower-case letters, digits and _, at most 63 "
                           "(postgresql://USER@HOST:PORT/DATABASE#nsrl_rds)")
    return urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, "")), table


def _connect(url: str):
    conninfo, table = parse(url)        # a URL holding a password is refused before anything else (no driver needed)
    try:
        import psycopg
    except ImportError as exc:
        # psycopg itself, or its libpq: Windows on Arm gets psycopg without psycopg-binary (no wheel there), so it
        # needs PostgreSQL's libpq on the PATH ("no pq wrapper available", Windows 11 ARM64, 2026-12-02)
        raise HashSetError('Postgres hash sets need psycopg and libpq: pip install -e ".[postgres]" in the checkout'
                           f" ({' '.join(str(exc).split())[:200]})") from None
    try:
        return psycopg.connect(conninfo, connect_timeout=CONNECT_SECONDS, autocommit=True), table
    except psycopg.Error as exc:
        raise HashSetError(f"the hash set's database could not be reached: {_said(exc)}") from None


def _said(exc) -> str:
    """A driver error in one line (libpq's text names the host and user, never the password)."""
    from .blob import scrub

    return scrub(" ".join(str(exc).split()))[:300]


def load(hash_set: HashSet) -> None:
    """The table's hash columns, and whether every row has a SHA-256 (NIST's rows do)."""
    connection, table = _connect(hash_set.path)
    import psycopg
    from psycopg import sql

    try:
        columns = {row[0] for row in connection.execute(
            "SELECT column_name FROM information_schema.columns WHERE table_name = %s AND table_schema = "
            "current_schema()", (table,))}
        if not columns:
            raise HashSetError(f"hash set {hash_set.name}: no table {table} in that database (put a set there with "
                               f"`cdexp hashsets import`)")
        hash_set.table = table
        hash_set.columns = {a: a for a in HASH_COLUMNS if a in columns}
        hash_set.name_column = "file_name" if "file_name" in columns else None
        hash_set.indexed = {row[0] for row in connection.execute(
            "SELECT a.attname FROM pg_index i JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = "
            "i.indkey[0] WHERE i.indrelid = to_regclass(%s)", (table,))}
        if "sha256" in hash_set.columns:
            missing = connection.execute(sql.SQL("SELECT EXISTS (SELECT 1 FROM {} WHERE sha256 IS NULL)").format(
                sql.Identifier(table))).fetchone()[0]
            hash_set.every_sha256 = not missing
    except psycopg.Error as exc:
        raise HashSetError(f"hash set {hash_set.name}: {_said(exc)}") from None
    finally:
        connection.close()


def rows_for(hash_set: HashSet, wanted: dict) -> dict:
    """As HashSet.rows_for: {(algorithm, lower-case hex): [(the name the set gives or "", {algorithm: hex of the
    row})]}. Where every row has a SHA-256, the other hashes are not looked up when SHA-256 is (a match on them alone
    would be a collision)."""
    from .hashset import MAX_ROWS_PER_HASH, _row_hashes

    import psycopg
    from psycopg import sql

    skip = set()
    if hash_set.every_sha256 and "sha256" in hash_set.columns and wanted.get("sha256"):
        skip = {a for a in hash_set.columns if a != "sha256" and wanted.get(a)}
        if skip and not any("not looked up" in n for n in hash_set.notes):
            hash_set.notes.append(f"hash set {hash_set.name}: {', '.join(sorted(skip))} not looked up: every row "
                                  f"has a SHA-256, and a match on {' or '.join(sorted(skip))} alone would be another "
                                  f"file's (a collision)")
    found: dict = {}
    connection, table = _connect(hash_set.path)
    try:
        for algorithm in hash_set.columns:
            digests = sorted(bytes.fromhex(d) for d in wanted.get(algorithm) or ())
            if not digests or algorithm in skip:
                continue
            name = sql.Identifier("file_name") if hash_set.name_column else sql.Literal("")
            every = sorted(hash_set.columns)
            query = sql.SQL("SELECT {col}, {name}, {every} FROM {table} WHERE {col} = ANY(%s)").format(
                col=sql.Identifier(algorithm), name=name, table=sql.Identifier(table),
                every=sql.SQL(", ").join(sql.Identifier(a) for a in every))
            for start in range(0, len(digests), 10_000):
                for digest, held, *values in connection.execute(query, (digests[start:start + 10_000],)):
                    rows = found.setdefault((algorithm, bytes(digest).hex()), [])
                    if len(rows) < MAX_ROWS_PER_HASH:
                        rows.append(("" if held is None else str(held), _row_hashes(every, values)))
    except psycopg.Error as exc:
        raise HashSetError(f"hash set {hash_set.name}: {_said(exc)}") from None
    finally:
        connection.close()
    return found


def _rows(source: str, log):
    """(sha256, sha1, md5, sha384, name) of each entry of a hash set file, each hash as bytes, None where it has none; an RDS
    set's entries once per SHA-256."""
    from . import hashset

    with open(source, "rb") as fh:
        head = fh.read(16)
    if head == SQLITE_MAGIC:
        found = hashset.load("import", "known-good", source)
        connection = hashset._open_sqlite(source)
        try:
            picks = [hashset._quote(found.columns[a]) if a in found.columns else "NULL" for a in HASH_COLUMNS]
            name = hashset._quote(found.name_column) if found.name_column else "NULL"
            # in SHA-256 order where the set has one (NIST's primary key leads with it: read in index order, no sort),
            # each SHA-256 once, with the first name the set gives it
            order = f" ORDER BY {picks[0]}" if "sha256" in found.columns else ""
            last = None
            for row in connection.execute(f"SELECT {', '.join(picks)}, {name} FROM {hashset._quote(found.table)}"
                                          f"{order}"):
                hashes = [_bytes(v) for v in row[:len(HASH_COLUMNS)]]
                if hashes[0] is not None and hashes[0] == last:
                    continue
                last = hashes[0]
                yield (*hashes, row[len(HASH_COLUMNS)])
        finally:
            connection.close()
        return
    for entries in text_entries(source):
        row = dict.fromkeys(HASH_COLUMNS)
        held = None
        for algorithm, digest, name in entries:
            if algorithm in ALGORITHMS.values() or algorithm in NAMED_ONLY.values():
                row[algorithm] = digest
            held = held or name
        yield (*(_bytes(row[a]) for a in HASH_COLUMNS), held)


def _bytes(value):
    """A hash as its bytes, from its hex (either case) or from bytes a set keeps as a BLOB (the engineering review's
    D-1002: they were dropped); None for none or anything not hex."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value) or None
    if not isinstance(value, str) or not value:
        return None
    try:
        return bytes.fromhex(value)
    except ValueError:
        return None


def import_set(source: str, url: str, replace: bool = False, log=lambda message: None) -> int:
    """Copy the hash set file at `source` into the table `url` names (created; with `replace`, an existing one
    dropped first), then index its hash columns. The number of rows copied."""
    connection, table = _connect(url)
    import psycopg
    from psycopg import sql

    name = sql.Identifier(table)
    copied = 0
    try:
        exists = connection.execute("SELECT to_regclass(%s) IS NOT NULL", (table,)).fetchone()[0]
        if exists and not replace:
            raise HashSetError(f"table {table} is there already: --replace to drop it and import again")
        with connection.transaction():
            if exists:
                connection.execute(sql.SQL("DROP TABLE {}").format(name))
            connection.execute(sql.SQL("CREATE TABLE {} (sha256 bytea, sha1 bytea, md5 bytea, sha384 bytea, "
                                       "file_name text)").format(name))
            with connection.cursor().copy(sql.SQL("COPY {} (sha256, sha1, md5, sha384, file_name) FROM STDIN")
                                          .format(name)) as copy:
                for row in _rows(source, log):
                    copy.write_row(row)
                    copied += 1
                    if copied % IMPORT_BATCH == 0:
                        log(f"copied {copied} rows")
            if not copied:            # nothing kept: the transaction is undone, the table not made
                raise HashSetError(f"{source}: no MD5, SHA-1, SHA-256 or SHA-384 hashes found: nothing imported")
        log(f"copied {copied} rows; indexing")
        connection.execute(sql.SQL("CREATE INDEX ON {} (sha256)").format(name))
        lacking = connection.execute(sql.SQL("SELECT EXISTS (SELECT 1 FROM {} WHERE sha256 IS NULL)").format(name)
                                     ).fetchone()[0]
        if lacking:                   # only then are the others looked up (lookup's rule)
            for column in ("sha1", "md5", "sha384"):
                connection.execute(sql.SQL("CREATE INDEX ON {} ({})").format(name, sql.Identifier(column)))
        connection.execute(sql.SQL("ANALYZE {}").format(name))
    except psycopg.Error as exc:
        raise HashSetError(f"import into {table}: {_said(exc)}") from None
    finally:
        connection.close()
    return copied
