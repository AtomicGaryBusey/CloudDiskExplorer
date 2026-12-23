"""Hash sets: lists of known files' hashes (MD5, SHA-1, SHA-256), each known-good (to set aside, as NIST's NSRL RDS
lists software's files) or known-bad (to flag), and a volume's files looked up in them (ops.run_hashset).

A set is a file on this computer, in one of these forms:

- NSRL RDS version 3 (a SQLite database): looked up in place with one join per algorithm, never loaded, as the full
  sets hold hundreds of millions of rows. The table with hash columns is found by its column names (FILE, with
  sha256, sha1, md5 and file_name, in NIST's layout), so a derived database works too.
- A CSV file with a header naming its columns: NSRL RDS 2.x's NSRLFile.txt ("SHA-1","MD5",...,"FileName"), and
  hashdeep's output (its "%%%% size,md5,sha256,filename" header).
- A plain list: a hash per line, with anything after it taken as the file's name there (md5sum, sha256sum and
  md5deep output). Lines starting with # are comments.

The algorithm of each hash is told by its length: 32 hex digits MD5, 40 SHA-1, 64 SHA-256. SHA-384 (96) is read only
from a column named for it (a CSV header, a SQLite column, as a cdexp manifest has): SHA3-384 is as long. A text set is loaded into
memory, up to MAX_TEXT_HASHES hashes; past that the rest is not loaded, and a note says so.

A set's rows are kept whole: a lookup gives, for each hash found, every hash of the row (or rows) holding it, so a
file is matched against a reference file and not against loose digests (rows_for). An MD5 that a row pairs with a
SHA-256 the file does not have is another file's: a conflict, as a planted collision would look, never a match.

Sets are registered by name (`cdexp hashsets add`), kept in CONFIG/hashsets.json, so the API and its clients name a
set and never a path on this computer."""

import csv
import io
import json
import re
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path

from .winpath import sqlite_uri

ALGORITHMS = {32: "md5", 40: "sha1", 64: "sha256"}
# Taken only from a column that names it, never told by length: 96 hex digits are SHA-384 or SHA3-384 alike
NAMED_ONLY = {96: "sha384"}
HEX = re.compile(r"[0-9A-Fa-f]+")
COLUMN_NAMES = {"md5": "md5", "sha1": "sha1", "sha-1": "sha1", "sha256": "sha256", "sha-256": "sha256",
                "sha384": "sha384", "sha-384": "sha384"}
NAME_COLUMNS = ("file_name", "filename", "name")
KINDS = ("known-good", "known-bad")
SET_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
MAX_TEXT_HASHES = 20_000_000    # hashes a text set loads (about 2 GB of memory); a larger one wants RDS v3's SQLite
MAX_LINE = 64 * 1024            # a longer line is skipped, not parsed
MAX_ROWS_PER_HASH = 64         # rows a lookup gives for one hash (one set may list a file under many names)
REGISTRY = "hashsets.json"
SQLITE_MAGIC = b"SQLite format 3\x00"


class HashSetError(Exception):
    pass


@dataclass
class HashSet:
    name: str
    kind: str                   # known-good or known-bad
    path: str
    hashes: dict = field(default_factory=dict)     # text sets: algorithm -> {lower-case hex: row (index, or a list)}
    rows: list = field(default_factory=list)       # text sets: each row's (name or None, {algorithm: lower-case hex})
    table: str | None = None    # SQLite sets: the table, its hash columns by algorithm, its name column
    columns: dict = field(default_factory=dict)
    name_column: str | None = None
    indexed: set = field(default_factory=set)       # SQLite sets: the algorithms whose column leads an index
    every_sha256: bool = False  # SQLite sets: the sha256 column is NOT NULL (every row has one, as in NIST's RDS v3)
    notes: list = field(default_factory=list)

    @property
    def algorithms(self) -> list[str]:
        return sorted(self.columns if self.table else (a for a, h in self.hashes.items() if h))

    def describe(self) -> str:
        if self.table and self.path.startswith(("postgresql://", "postgres://")):
            return f"{self.name} ({self.kind}): Postgres table {self.table}, {', '.join(self.algorithms)}"
        if self.table:
            return f"{self.name} ({self.kind}): SQLite table {self.table}, {', '.join(self.algorithms)}"
        counts = ", ".join(f"{len(self.hashes[a])} {a}" for a in self.algorithms)
        return f"{self.name} ({self.kind}): {counts or 'no hashes'}"

    def lookup(self, wanted: dict) -> dict:
        """{(algorithm, lower-case hex): the file's name in the set, or ""} for each of `wanted` ({algorithm: set of
        lower-case hex}) the set holds."""
        return {key: rows[0][0] for key, rows in self.rows_for(wanted).items()}

    def rows_for(self, wanted: dict) -> dict:
        """{(algorithm, lower-case hex): [(name in the set or "", {algorithm: lower-case hex of that row})]} for each
        of `wanted` ({algorithm: set of lower-case hex}) the set holds: the whole rows, at most MAX_ROWS_PER_HASH."""
        if self.path.startswith(("postgresql://", "postgres://")):
            from . import hashset_pg

            return hashset_pg.rows_for(self, wanted)
        found: dict = {}
        if self.table is None:
            for algorithm, digests in wanted.items():
                held = self.hashes.get(algorithm) or {}
                for digest in digests:
                    if digest in held:
                        at = held[digest]
                        found[(algorithm, digest)] = [(self.rows[i][0] or "", dict(self.rows[i][1]))
                                                      for i in (at if isinstance(at, list) else [at])]
            return found
        connection = _open_sqlite(self.path)
        # NIST's RDS v3 indexes sha256 only (FILE's primary key starts with it): an MD5 or SHA-1 lookup there reads the
        # whole table (91 s for the 35 GB iOS minimal set). Each of its rows holds all three, so where SHA-256 is
        # looked up through an index, the unindexed ones are not: a match on them alone would be a collision, another
        # file passing for a known one (checked on RDS 2026.03.1, 2026-11-05)
        skip = set()
        if "sha256" in self.indexed and self.every_sha256 and wanted.get("sha256"):
            skip = {a for a in self.columns if a not in self.indexed and wanted.get(a)}
            if skip and not any("not indexed" in n for n in self.notes):
                self.notes.append(f"hash set {self.name}: {', '.join(sorted(skip))} not looked up: the set indexes "
                                  f"sha256 only, each of its rows has all its hashes, and a match on "
                                  f"{' or '.join(sorted(skip))} alone would be another file's (a collision)")
        algorithms = sorted(self.columns)
        picks = ", ".join(f"f.{_quote(self.columns[a])}" for a in algorithms)
        try:
            connection.execute("CREATE TEMP TABLE wanted (h TEXT PRIMARY KEY, lower TEXT)")
            for algorithm, column in self.columns.items():
                digests = wanted.get(algorithm) or ()
                if not digests or algorithm in skip:
                    continue
                connection.execute("DELETE FROM temp.wanted")
                # as text in either case, and as bytes: a set may keep its hashes as BLOBs, which no text equals
                # (the engineering review's D-1002: such a known-bad set loaded and matched nothing)
                connection.executemany("INSERT OR IGNORE INTO temp.wanted VALUES (?, ?)",
                                       [(v, d) for d in digests for v in (d, d.upper(), _hex_bytes(d)) if v])
                name = f"f.{_quote(self.name_column)}" if self.name_column else "''"
                # through the index, the wanted hashes first (CROSS JOIN fixes the order: SQLite, with no statistics
                # on the temporary table, scanned the 35 GB table instead: 91 s, not 1 ms); with no index, one scan of
                # the table probing the wanted hashes
                join = "CROSS JOIN" if algorithm in self.indexed else "JOIN"
                for lower, held_name, *values in connection.execute(
                        f"SELECT w.lower, {name}, {picks} FROM temp.wanted w {join} {_quote(self.table)} f "
                        f"ON f.{_quote(column)} = w.h"):
                    rows = found.setdefault((algorithm, lower), [])
                    if len(rows) < MAX_ROWS_PER_HASH:
                        rows.append((str(held_name) if held_name is not None else "", _row_hashes(algorithms, values)))
        except sqlite3.Error as exc:
            raise HashSetError(f"hash set {self.name}: {exc}") from None
        finally:
            connection.close()
        return found


def _hex_bytes(digest: str) -> bytes | None:
    """A lower-case hex hash as its bytes; None for anything not hex."""
    try:
        return bytes.fromhex(digest)
    except ValueError:
        return None


def _row_hashes(algorithms: list, values) -> dict:
    """{algorithm: lower-case hex} of a row's hash columns that hold a hash of that algorithm (text or bytes)."""
    out = {}
    for algorithm, value in zip(algorithms, values):
        if isinstance(value, (bytes, bytearray, memoryview)):
            value = bytes(value).hex()
        if isinstance(value, str) and _named(value.strip(), algorithm):
            out[algorithm] = value.strip().lower()
    return out


def _quote(identifier: str) -> str:
    return '"' + identifier.replace('"', '""') + '"'


def _open_sqlite(path: str):
    try:
        return sqlite3.connect(sqlite_uri(path, "mode=ro&immutable=1"), uri=True)
    except sqlite3.Error as exc:
        raise HashSetError(f"{path}: {exc}") from None


def load(name: str, kind: str, path: str) -> HashSet:
    """The hash set in the file at `path` (see the module's docstring for the forms read)."""
    if kind not in KINDS:
        raise HashSetError(f"a hash set is known-good or known-bad, not {kind!r}")
    hash_set = HashSet(name, kind, str(path))
    if str(path).startswith(("postgresql://", "postgres://")):
        from . import hashset_pg

        hashset_pg.load(hash_set)
        return hash_set
    try:
        with open(path, "rb") as fh:
            head = fh.read(16)
    except OSError as exc:
        raise HashSetError(f"{path}: {exc.strerror or exc}") from None
    if head == SQLITE_MAGIC:
        _load_sqlite(hash_set)
    else:
        _load_text(hash_set)
    if not hash_set.algorithms:
        raise HashSetError(f"{path}: no MD5, SHA-1 or SHA-256 hashes found")
    return hash_set


def _load_sqlite(hash_set: HashSet) -> None:
    connection = _open_sqlite(hash_set.path)
    try:
        tables = [row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]
        best = None
        for table in sorted(tables, key=lambda t: (t.upper() != "FILE", t)):
            info = connection.execute(f"PRAGMA table_info({_quote(table)})").fetchall()
            names = [row[1] for row in info]
            not_null = {row[1] for row in info if row[3]}
            columns = {}
            for column in names:
                algorithm = COLUMN_NAMES.get(column.lower())
                if algorithm and algorithm not in columns:
                    columns[algorithm] = column
            if columns:
                named = next((c for c in names if c.lower() in NAME_COLUMNS), None)
                leading = set()
                for index in connection.execute(f"PRAGMA index_list({_quote(table)})").fetchall():
                    first = connection.execute(f"PRAGMA index_info({_quote(index[1])})").fetchone()
                    if first is not None:
                        leading.add(first[2])
                best = (table, columns, named, {a for a, c in columns.items() if c in leading},
                        columns.get("sha256") in not_null)
                break
    except sqlite3.Error as exc:
        raise HashSetError(f"{hash_set.path}: {exc}") from None
    finally:
        connection.close()
    if best is None:
        raise HashSetError(f"{hash_set.path}: a SQLite database with no table of md5, sha1 or sha256 columns")
    hash_set.table, hash_set.columns, hash_set.name_column, hash_set.indexed, hash_set.every_sha256 = best


def text_entries(path: str):
    """Each line's [(algorithm, lower-case hex, name or None)] of a CSV or plain-list hash set, in order."""
    counted = content = 0
    header = None
    with open(path, "rb") as raw:
        text = io.TextIOWrapper(raw, encoding="utf-8", errors="replace", newline="")
        for line in text:
            if len(line) > MAX_LINE:
                continue
            line = line.strip().lstrip("\ufeff")
            if not line or line.startswith("#"):
                continue
            if line.startswith("%%%%"):         # hashdeep: its column header, or its other remarks
                fields = [f.strip().lower() for f in line[4:].strip().split(",")]
                if any(f in COLUMN_NAMES for f in fields):
                    header = fields
                continue
            content += 1                        # a comment or blank line before the header is not a data line (D-1002)
            if header is None and content <= 1 + counted:
                fields = [f.strip().lower() for f in next(csv.reader([line]))]
                if any(f in COLUMN_NAMES for f in fields) and not any(_algorithm(f) for f in fields):
                    header = fields
                    continue
            entries = _csv_entries(line, header) if header else _line_entries(line)
            if entries:
                counted += 1
                yield entries


def _load_text(hash_set: HashSet) -> None:
    counted = 0
    for entries in text_entries(hash_set.path):
        if counted + len(entries) > MAX_TEXT_HASHES:
            hash_set.notes.append(f"{hash_set.name}: only the first {counted} hashes loaded "
                                  f"(the file holds more; NSRL RDS v3's SQLite is looked up in place, and "
                                  f"`hashsets import` puts a set in Postgres)")
            return
        index = len(hash_set.rows)
        hash_set.rows.append((entries[0][2], {algorithm: digest for algorithm, digest, _ in entries}))
        for algorithm, digest, _held in entries:
            held = hash_set.hashes.setdefault(algorithm, {})
            at = held.get(digest)
            if at is None:
                held[digest] = index
            elif isinstance(at, list):
                if len(at) < MAX_ROWS_PER_HASH:
                    at.append(index)
            elif at != index:
                held[digest] = [at, index]
            counted += 1


def _algorithm(value: str) -> str | None:
    return ALGORITHMS.get(len(value)) if HEX.fullmatch(value) else None


def _named(value: str, algorithm: str) -> bool:
    """Whether `value` is a hash of `algorithm`, taken from a column that names it (SHA-384 only so)."""
    return bool(HEX.fullmatch(value)) and algorithm in (ALGORITHMS.get(len(value)), NAMED_ONLY.get(len(value)))


def _csv_entries(line: str, header: list) -> list:
    try:
        values = next(csv.reader([line]))
    except csv.Error:
        return []
    row = dict(zip(header, (v.strip() for v in values)))
    held_name = next((row[c] for c in NAME_COLUMNS if row.get(c)), None)
    found = []
    for column, value in row.items():
        algorithm = COLUMN_NAMES.get(column)
        if algorithm and _named(value, algorithm):
            found.append((algorithm, value.lower(), held_name))
    return found


def _line_entries(line: str) -> list:
    first, _, rest = line.partition(" ") if " " in line else line.partition("\t")
    first = first.strip().strip('"')
    algorithm = _algorithm(first)
    if algorithm is None:
        return []
    held_name = rest.strip().lstrip("*").strip() or None      # md5sum marks a binary-mode file with *
    return [(algorithm, first.lower(), held_name)]


# -- the registry ------------------------------------------------------------------------------------------------

def registry(config: Path) -> dict:
    """{name: {"kind", "path"}} of the registered sets."""
    from . import private

    path = Path(config) / REGISTRY
    try:
        data = json.loads(private.read_text(path))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        raise HashSetError(f"{path}: {exc}") from None
    return {k: v for k, v in data.items() if isinstance(v, dict) and v.get("kind") in KINDS and v.get("path")} \
        if isinstance(data, dict) else {}


def register(config: Path, name: str, kind: str, path: str) -> HashSet:
    if not SET_NAME.fullmatch(name):
        raise HashSetError(f"a set's name is letters, digits, '.', '_' and '-', at most 64, not {name!r}")
    full = path if str(path).startswith(("postgresql://", "postgres://")) else str(Path(path).expanduser().resolve())
    hash_set = load(name, kind, full)
    sets = registry(config)
    sets[name] = {"kind": kind, "path": full}
    Path(config).mkdir(parents=True, exist_ok=True)
    (Path(config) / REGISTRY).write_text(json.dumps(sets, indent=1, sort_keys=True), encoding="utf-8")
    return hash_set


def unregister(config: Path, name: str) -> None:
    sets = registry(config)
    if name not in sets:
        raise HashSetError(f"no hash set {name!r}")
    del sets[name]
    (Path(config) / REGISTRY).write_text(json.dumps(sets, indent=1, sort_keys=True), encoding="utf-8")


def named(config: Path, name: str) -> HashSet:
    sets = registry(config)
    if name not in sets:
        raise HashSetError(f"no hash set {name!r}" + (f"; registered: {', '.join(sorted(sets))}" if sets else
                                                       "; register one with `cdexp hashsets add`"))
    return load(name, sets[name]["kind"], sets[name]["path"])
