"""SQLite records read from a database's pages and its write-ahead log's frames, live and deleted, without SQLite.

For a database that SQLite itself cannot open as it was: deleted (its file overwritten, only its -wal left), or
whose rows were deleted. A table's rows are in its b-tree's leaf pages (type 0x0D, [the SQLite file format] 1.6):
a pointer array names each live cell, and a cell is [payload length][rowid][record header: its length, then a serial
type per column][the column values]. A row deleted from a page leaves its bytes where they were until something is
written over them; a page that loses all its rows keeps them all. They are found here by their record header, which
must give the table's number of columns with serial types its columns' declared types allow, and values that decode
(text as UTF-8 with no control characters). The rowid comes from the varint before the header where the payload
length before it agrees; a deleted cell's first four bytes are often overwritten (a freeblock's header), and then it
is unknown.

The write-ahead log ([the SQLite file format] 4) holds whole pages, a frame each ([page number][commit size][salts]
[checksums][page]), each a later version of a page than the database file's; frames that are
not of the database now (left from before the log was started again, or never committed) are read as older ones, and
their records say so (wal_parts). A record is `live` in the newest copy of its page, an `older
copy` in an earlier one (a version the database has since replaced), `deleted` when carved from a page's free space.
Overflow pages are not followed: a value that continues on one is cut where the page's part of the record ends, the
columns after it are None, and the record says so.
A deleted record is looked for only where its header's length fits in one byte (127 bytes of serial types: about 60
columns or more need two), and the search is bounded: MAX_TABLES tables, MAX_CARVED bytes of free space,
MAX_SCHEMA_BYTES for the schema, MAX_TREE_STEPS pointers walked.
"""

from __future__ import annotations

import functools
import itertools
import math
import contextvars
import re
from collections import Counter
import struct
from dataclasses import dataclass, field, replace

from . import bounded

HEADER = b"SQLite format 3\x00"
WAL_MAGIC = (0x377F0682, 0x377F0683)
PAGE_SIZES = [512 << n for n in range(8)]
LOST_START = 8192               # bytes of a -wal's start that may be damaged with its header, looked past for its frames
MAX_PAGES = 200_000             # pages and frames read from one database and its log
MAX_RECORDS = 1_000_000
MAX_COLUMNS = 128
MAX_VALUES = 16_000_000         # values kept in all: a row of two bytes can stand for a table's 128 columns
MAX_TABLES = 64                 # tables a schema gives that are carved for (the most columns first)
MAX_GONE = 4_096                # WITHOUT ROWID tables remembered from every schema, until those in use are known
MAX_CARVED = 32 << 20           # bytes of free space searched for deleted records, per database
MAX_HEADER_TRIES = 4_000_000    # tables tried on freeblock headers, per database (DECODE_COST for a full decode)
DECODE_COST = 16
MAX_OLDER_DECODES = 400_000     # records tried as rows from before a column was added, per database
INTERNAL = {"sqlite_sequence": ["name", "seq"], "sqlite_stat1": ["tbl", "idx", "stat"],         # SQLite's own tables
            "sqlite_stat2": ["tbl", "idx", "sampleno", "sample"],
            "sqlite_stat3": ["tbl", "idx", "neq", "nlt", "ndlt", "sample"],
            "sqlite_stat4": ["tbl", "idx", "neq", "nlt", "ndlt", "sample"]}
MAX_UNREAD_NAMES = 50            # tables not read, named in a note
WITHOUT_ROWID = ("a WITHOUT ROWID table, whose rows SQLite keeps in an index: dropped since, or its key is in a form "
                 "this reader does not parse (a copy opened with SQLite has the rows in use)")
MAX_SCHEMA_BYTES = 32 << 20     # bytes searched for the schema (sqlite_master records, CREATE TABLE text)
MAX_SQL = 8192                  # characters of a CREATE TABLE statement parsed
MAX_FOLLOWED = 64 << 20        # bytes read from overflow pages for rows whose column types go on there
MAX_TREE_STEPS = 1_000_000      # child pointers followed walking the b-trees
SCHEMAS_PAGE = ("it lies on a page of sqlite_master, SQLite's own list of tables and indexes, which holds no row of a table: "
                "which table it is of is a guess")


@dataclass
class Table:
    name: str
    columns: list[str]
    kinds: list[str]                    # "text", "integer", "real", "blob" or "" (any), by declared type
    alias: int | None = None            # the INTEGER PRIMARY KEY column (stored as NULL; its value is the rowid)
    key: int = 0                        # a WITHOUT ROWID table's key: its first so many columns
    declared: list | None = None        # a WITHOUT ROWID table's columns as declared (`columns`: as its rows hold them)


@dataclass
class Record:
    table: str | None
    values: dict
    rowid: int | None
    state: str                          # live, older copy, deleted
    where: str                          # "page N of FILE" or "frame N of FILE (page N)"
    offset: int
    notes: list = field(default_factory=list)


def varint(data, at: int) -> tuple[int, int]:
    """(value, the offset after it) of a SQLite varint at `at`; IndexError past the end."""
    value = 0
    for k in range(9):
        byte = data[at + k]
        if k == 8:
            return (value << 8) | byte, at + 9
        value = (value << 7) | (byte & 0x7F)
        if byte < 0x80:
            return value, at + k + 1
    raise IndexError


def _size(serial: int) -> int | None:
    if serial in (10, 11):
        return None
    if serial >= 12:
        return (serial - 12) // 2
    return (0, 1, 2, 3, 4, 6, 8, 8, 0, 0)[serial]


# The database's text encoding, from its header (offset 56: 1 UTF-8, 2 UTF-16LE, 3 UTF-16BE), for the read() in
# progress: set there, per thread of work (the GUI runs jobs side by side). FileZilla's queue.sqlite3 is UTF-16LE: its
# schema read as UTF-8 was rejected as control characters, and the file said "no schema at all" (the MCP server's round
# r1220, the Windows 10 case)
TEXT_ENCODING: contextvars.ContextVar = contextvars.ContextVar("sqlite_text_encoding", default="utf-8")
ENCODINGS = {1: "utf-8", 2: "utf-16-le", 3: "utf-16-be"}


def text_encoding(data: bytes | None) -> str | None:
    """The text encoding a database's header names, or None (no header, or a value SQLite does not write)."""
    if not data or len(data) < 60 or not data.startswith(HEADER):
        return None
    return ENCODINGS.get(struct.unpack(">I", data[56:60])[0])


def _value(serial: int, raw: bytes):
    if serial == 0:
        return None
    if 1 <= serial <= 6:
        return int.from_bytes(raw, "big", signed=True)
    if serial == 7:
        return struct.unpack(">d", raw)[0]
    if serial in (8, 9):
        return serial - 8
    if serial % 2:
        return raw.decode(TEXT_ENCODING.get())  # strict: a carved record whose text does not decode is not one
    return bytes(raw)


def _allowed(kind: str, serial: int) -> bool:
    if serial == 0:
        return True
    if kind == "text":
        return serial >= 13 and serial % 2 == 1
    if kind in ("integer", "real"):
        return 1 <= serial <= 9
    if kind == "blob":
        return serial >= 12 and serial % 2 == 0
    return True


def _affinity(declared: str) -> str:
    """SQLite's affinity rules (3.1 of its datatype document), simplified to what a value may be."""
    upper = declared.upper()
    if "INT" in upper:
        return "integer"
    if any(word in upper for word in ("CHAR", "CLOB", "TEXT")):
        return "text"
    if any(word in upper for word in ("REAL", "FLOA", "DOUB")):
        return "real"
    if "BLOB" in upper:
        return "blob"
    return ""


def _sql_shape(sql: str) -> tuple[str, str]:
    """(the statement with its comments turned to spaces, the same with every comma and parenthesis inside quotes
    turned to a filler), both as long as `sql`: the second is where the statement's own commas and parentheses are.
    SQL comments (-- to the line's end, /* */) and quoted text ('...', "...", `...`, [...]) can hold either (the
    adversarial review of 2026-11-12: `id INTEGER, -- the row id, unique` gave columns named "--")."""
    clean, shape = [], []
    at, size = 0, len(sql)
    closers = {"'": "'", '"': '"', "`": "`", "[": "]"}
    while at < size:
        c = sql[at]
        if c == "-" and sql[at:at + 2] == "--":
            end = sql.find("\n", at)
            end = size if end < 0 else end
            clean.append(" " * (end - at))
            shape.append(" " * (end - at))
            at = end
        elif c == "/" and sql[at:at + 2] == "/*":
            end = sql.find("*/", at + 2)
            end = size if end < 0 else end + 2
            clean.append(" " * (end - at))
            shape.append(" " * (end - at))
            at = end
        elif c in closers:
            end = at + 1                    # to the closing quote; a doubled one inside is the quote itself ("a""b")
            while True:
                end = sql.find(closers[c], end)
                if end < 0:
                    end = size
                    break
                end += 1
                if c == "[" or sql[end:end + 1] != closers[c]:
                    break
                end += 1
            clean.append(sql[at:end])
            shape.append("".join("\x00" if x in ",()" else x for x in sql[at:end]))
            at = end
        else:
            clean.append(c)
            shape.append(c)
            at += 1
    return "".join(clean), "".join(shape)


NAME = r"(?:\"(?:[^\"]|\"\")*\"|\[[^\]]*\]|`(?:[^`]|``)*`|'(?:[^']|'')*'|[^\s(),\"'`\[]+)"
KEY_CONSTRAINT = re.compile(rf"(?is)\s*(?:CONSTRAINT\s+{NAME}\s+)?PRIMARY\s+KEY\s*\(")
TYPE_ENDS = {"CONSTRAINT", "PRIMARY", "NOT", "NULL", "UNIQUE", "CHECK", "DEFAULT", "COLLATE", "REFERENCES", "GENERATED",
             "AS", "ON"}


def _unquoted(name: str) -> str:
    """A name as SQLite has it: without its quotes, a doubled one inside being the quote itself."""
    quote = name[:1]
    if quote == "[":
        return name[1:-1]
    return name[1:-1].replace(quote * 2, quote) if quote and quote in "\"`'" else name


def _key_columns(part: str) -> list[str] | None:
    """The column names of a table constraint PRIMARY KEY (...), as written; None where one is no plain name, or where
    a column is there twice with a collation of its own (SQLite may then store it twice)."""
    clean, shape = _sql_shape(part)
    found = KEY_CONSTRAINT.match(clean)
    end = shape.find(")", found.end()) if found else -1
    if end < 0:
        return None
    names, begin = [], found.end()
    for at in [n for n in range(begin, end) if shape[n] == ","] + [end]:
        one = re.fullmatch(rf"(?is)\s*({NAME})(\s+COLLATE\s+{NAME})?(?:\s+(?:ASC|DESC))?(?:\s+AUTOINCREMENT)?\s*",
                           clean[begin:at])
        if not one:
            return None
        names.append(_unquoted(one[1]))
        begin = at + 1
    if len({n.lower() for n in names}) < len(names) and re.search(r"(?i)\bCOLLATE\b", clean[found.end():end]):
        return None
    return names


def parse_create(sql: str, without_rowid: bool = False) -> Table | None:
    """A CREATE TABLE statement's columns (not its constraints), or None for anything else. Columns SQLite works out
    when they are asked for (GENERATED ... VIRTUAL) are not in a row, so not among them. `without_rowid`: a WITHOUT
    ROWID table instead (None for any other), its columns in the order its rows hold them: the primary key's first,
    then the rest."""
    sql, shape = _sql_shape((sql or "")[:MAX_SQL])
    found = re.match(r"(?is)\s*CREATE\s+(?:TEMP\w*\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?"
                     r"(?:\"(?P<q1>[^\"]+)\"|\[(?P<q2>[^\]]+)\]|`(?P<q3>[^`]+)`|'(?P<q4>[^']+)'|(?P<bare>[^\s(]+))\s*\(",
                     sql)
    if not found:
        return None
    depth, end = 1, None                        # the column list: to its balanced closing parenthesis
    for at in range(found.end(), len(shape)):
        depth += (shape[at] == "(") - (shape[at] == ")")
        if depth == 0:
            end = at
            break
    # After the column list only table options: separators, WITHOUT ROWID and STRICT. The pattern's
    # parts cannot match the same characters, so it does not backtrack.
    if end is None or not re.fullmatch(r"(?i)[\s,]*(?:(?:WITHOUT\s+ROWID|STRICT)[\s,]*)*", sql[end + 1:]) \
            or bool(re.search(r"(?i)\bWITHOUT\s+ROWID\b", sql[end + 1:])) != without_rowid:
        return None
    name = next(found[g] for g in ("q1", "q2", "q3", "q4", "bare") if found[g])
    parts, depth, begin = [], 0, found.end()        # split at the statement's own commas, the text taken as written
    for at in range(found.end(), end):
        char = shape[at]
        depth += (char == "(") - (char == ")")
        if char == "," and depth == 0:
            parts.append(sql[begin:at])
            begin = at + 1
    parts.append(sql[begin:end])
    table = Table(name, [], [])
    declared_types, key, own_key, whole = {}, [], None, True
    for part in parts:
        # the column's name: quoted (it can then hold spaces and commas, and is never a constraint's keyword), or
        # the first word; then its declaration
        named = re.match(r"(?s)\s*(?:\"((?:[^\"]|\"\")*)\"|\[([^\]]*)\]|`((?:[^`]|``)*)`|'((?:[^']|'')*)')\s*(.*)$",
                         part)
        if named:
            # as SQLite names it: a doubled quote inside is one quote, and an empty name is a column all the same
            # (dropping it shifted every column after it: the second adversarial review of 2026-11-12)
            at_group = next(n for n, g in enumerate(named.groups()[:4]) if g is not None)
            name = named.groups()[at_group]
            quote = ('"', None, "`", "'")[at_group]
            name = name.replace(quote * 2, quote) if quote else name
            rest = named[5].split()
        else:
            words = part.strip().split()
            # the first word up to a parenthesis: UNIQUE(x) and CHECK(x > 0) are constraints, not columns named so
            lead = re.match(r"\w+", part.strip())
            if lead and lead[0].upper() in ("PRIMARY", "UNIQUE", "FOREIGN", "CHECK", "CONSTRAINT") and \
                    part.strip()[len(lead[0]):][:1] in ("", " ", "\t", "\n", "\r", "("):
                words = [lead[0].upper()] + words
            if words and words[0].upper() in ("PRIMARY", "CONSTRAINT") and KEY_CONSTRAINT.match(part):
                key = _key_columns(part)
            if not words or words[0].upper() in ("PRIMARY", "UNIQUE", "FOREIGN", "CHECK", "CONSTRAINT"):
                continue
            name, rest = words[0], words[1:]
        # what follows the name, its quoted text and what is in parentheses left out: the type, the column's own key
        # and whether it is stored (`id INTEGER NOT NULL PRIMARY KEY` is the rowid, `INTEGER PRIMARY KEY DESC` is not)
        bare = _outside(" ".join(rest))
        words_of = bare.upper().split()
        kind = next((n for n, w in enumerate(words_of) if w.split("(")[0] in TYPE_ENDS), len(words_of))
        declared_types[name.lower()] = " ".join(words_of[:kind])
        if re.search(r"(?i)(?:\bGENERATED\s+ALWAYS\s+)?\bAS\s*\(", bare) and not re.search(r"(?i)\bSTORED\b", bare):
            continue
        own = re.search(r"(?i)\bPRIMARY\s+KEY\b(\s+DESC\b)?", bare)
        if own:
            own_key = name
        declared = " ".join(w for w in rest if w.upper() not in ("NOT", "NULL", "PRIMARY", "KEY", "UNIQUE"))
        if own and not own[1] and declared_types[name.lower()] == "INTEGER":
            table.alias = len(table.columns)
        table.columns.append(name)
        table.kinds.append(_affinity(declared.split("(")[0]))
        if len(table.columns) >= MAX_COLUMNS:
            whole = False
            break
    lowered = [c.lower() for c in table.columns]
    if without_rowid:
        # the key's columns first, each once, and then the others: all must be known, or values get others' names
        first = [own_key] if own_key is not None else key
        if not first or not whole or any(n.lower() not in lowered for n in first) or len(set(lowered)) < len(lowered):
            return None
        order = list(dict.fromkeys(lowered.index(n.lower()) for n in first))
        keys = len(order)
        order += [n for n in range(len(lowered)) if n not in order]
        return Table(table.name, [table.columns[n] for n in order], [table.kinds[n] for n in order],
                     declared=table.columns, key=keys)
    # A table constraint PRIMARY KEY (column) on one column declared exactly INTEGER makes it the rowid too
    if table.alias is None and key and len(key) == 1 and declared_types.get(key[0].lower()) == "INTEGER" \
            and key[0].lower() in lowered:
        table.alias = lowered.index(key[0].lower())
    return table if table.columns else None


def _outside(text: str) -> str:
    """A declaration without its quoted text and without what its parentheses hold ("AS (upper(a)) STORED" -> "AS ( )
    STORED"): a word in either is no keyword of the statement."""
    _, shape = _sql_shape(text)
    out, depth, at = [], 0, 0
    closers = {"'": "'", '"': '"', "`": "`", "[": "]"}
    while at < len(shape):
        c = shape[at]
        if c in closers:
            end = shape.find(closers[c], at + 1)
            at = len(shape) if end < 0 else end + 1
            out.append(" ")
            continue
        depth -= c == ")"
        if depth <= 0:
            out.append(c)
        depth += c == "("
        at += 1
    return "".join(out)


MASTER = Table("sqlite_master", ["type", "name", "tbl_name", "rootpage", "sql"], ["text", "text", "text", "integer",
                                                                                    "text"])


def _decode(page: bytes, at: int, table: Table, end: int, overflow: bool = False, short: bool = False,
            own: bool = False, freed: bool = False) -> tuple[dict, int, list] | None:
    """The record whose header starts at `at` read as a row of `table`: (values, the offset after it, notes), or None
    when it is not one. `short`: the page is known to be the table's, so a row may have fewer values than the table
    has columns (one written before ALTER TABLE ADD COLUMN: SQLite does not rewrite it). `own`: nor are the types a
    guide to whose row it is, as SQLite keeps any type in any column."""
    try:
        length, after = varint(page, at)
    except IndexError:
        return None
    if not 2 <= length <= 1 + 9 * len(table.columns) or at + length > end:
        return None
    serials, cursor = [], after
    while cursor < at + length:
        try:
            serial, cursor = varint(page, cursor)
        except IndexError:
            return None
        serials.append(serial)
    if cursor != at + length or len(serials) > len(table.columns) or (len(serials) < len(table.columns) and not short):
        return None
    decoded = _decode_body(page, serials, at + length, table, end, overflow, freed, own)
    if decoded is not None and len(serials) < len(table.columns):
        later = tuple(table.columns[len(serials):])
        decoded[0].update(dict.fromkeys(later))
        decoded[2].append(_later_columns(later))
    return decoded


@functools.lru_cache(maxsize=256)
def _later_columns(later: tuple) -> str:
    """The note of a row with fewer values than its table has columns: one string for all such rows, and short (a
    crafted table's 128 long names in each of a million notes)."""
    return (", ".join(c[:80] for c in later[:5]) + (f" and {len(later) - 5} more" if len(later) > 5 else "")
            + " not in the row: written before the column was added, so SQLite shows the column's default")


def _local_size(payload: int, usable: int, index: bool = False) -> int:
    """The bytes of a table-leaf cell's payload kept on its page ([the SQLite file format] 1.6: X = U - 35; past it,
    M = ((U - 12) * 32 / 255) - 23 and K = M + ((P - M) % (U - 4)), K if K <= X else M); the rest is on overflow
    pages, the 4-byte number of the first one after the local part. An `index` page's cells keep less: X = ((U - 12) *
    64 / 255) - 23."""
    most = (usable - 12) * 64 // 255 - 23 if index else usable - 35
    if payload <= most:
        return payload
    least = (usable - 12) * 32 // 255 - 23
    k = least + (payload - least) % (usable - 4)
    return k if k <= most else least


@dataclass
class Kept:
    """The bytes at every page's end that the database's header says are kept for an extension (`size`), and the pages of
    the database as it is: the file's (`count` of `page` bytes in `data`), and the -wal's frames in effect. The size only
    tells how a long cell is divided. No page is cut short by it: the byte is the evidence's to edit, and what lies there
    is read and carved as the rest of its page."""
    size: int = 0
    data: bytes = b""
    page: int = 0
    count: int = 0
    frames: dict = field(default_factory=dict)
    left: list = field(default_factory=lambda: [MAX_TREE_STEPS])        # [overflow pages looked at to tell a division]

    def following(self, number: int) -> int | None:
        """The page number an overflow page begins with (0: it is the last), or None where the database has no such page."""
        if number < 2 or number not in self.frames and number > self.count:
            return None
        return struct.unpack_from(">I", *((self.frames[number],) if number in self.frames else
                                          (self.data, (number - 1) * self.page)))[0]

    def chain(self, number: int, wanted: int, used: int) -> bool:
        """Whether the chain of overflow pages from `number` ends where `wanted` bytes do."""
        for _ in range(-(-wanted // (used - 4))):
            self.left[0] -= 1
            number = self.following(number) if self.left[0] > 0 else None
            if number is None:
                return False
        return number == 0


KEPT: contextvars.ContextVar = contextvars.ContextVar("kept", default=Kept())


def _on_page(page: bytes, at: int, payload: int, index: bool = False) -> tuple[int, int]:
    """(the bytes of the payload at `at` that its page has, the bytes a page has for cells). As SQLite counts them, without
    what the header says is kept, unless only the count with the whole page leads to a page of the database, or both do and
    only that one's chain of pages is as long as the payload needs. (Both decode, the bytes being cut at another place: the
    chain tells them apart.)"""
    size, kept = len(page), KEPT.get()
    whole = _local_size(payload, size, index)
    if not kept.size or size - kept.size < 480:             # SQLite leaves a page no fewer
        return whole, size
    used = size - kept.size
    local = _local_size(payload, used, index)
    if min(local, whole) >= payload:
        return local, used

    def first(part: int) -> int | None:
        """The first overflow page's number, 0 where none is needed, None where the database has no such page."""
        if part >= payload:
            return 0
        number = struct.unpack_from(">I", page, at + part)[0] if at + part + 4 <= size else 0
        return number if kept.following(number) is not None else None

    claimed, other = first(local), first(whole)
    if other is None or claimed is not None and (kept.chain(claimed, payload - local, used)
                                                 or not kept.chain(other, max(payload - whole, 0), size)):
        return local, used
    return whole, size


@functools.lru_cache(maxsize=8)
def _kept_note(kept: int) -> list:
    return [f"in the last {kept} bytes of its page, or partly, which the database's header says are kept for no record"]


def _in_kept(page: bytes, end: int) -> list:
    """The note of a record that ends in the bytes the header says are kept."""
    kept = KEPT.get().size
    return _kept_note(kept) if kept and end > len(page) - kept else []


def _decode_body(page: bytes, serials: list, body: int, table: Table, end: int,
                 overflow: bool = False, freed: bool = False, own: bool = False) -> tuple[dict, int, list] | None:
    """The values a record's serial types give, read from `body` on: (values, the offset after them, notes), or None
    when they are not a row of `table`. A value that runs past `end` (onto an overflow page, not followed) is cut
    there and said to be; the columns after it are not on the page: None, and said to be, the row kept (the
    engineering review's D-401: the whole row was dropped). `freed`: `end` is a freed cell's, and a value that runs
    past it was written over by a later row, which is what is said."""
    values, notes, unread = {}, [], []
    cut = False
    for name, kind, serial, index in zip(table.columns, table.kinds, serials, range(len(serials))):
        size = _size(serial)
        if size is None or not (own or _allowed(kind, serial)):
            return None
        if index == table.alias and serial != 0:
            return None
        if cut:
            if size == 0:
                values[name] = _value(serial, b"")
            else:
                values[name] = None
                unread.append(name)
            continue
        raw = page[body:min(body + size, end)]
        if len(raw) < size:
            if serial >= 12 and raw:            # running onto an overflow page (not followed), or past the space
                notes.append(f"{name[:80]} cut where its freed space ends ({len(raw)} of {size} bytes): the rest was written over "
                             f"since, and the last bytes shown may be a later row's" if freed else
                             f"{name[:80]} cut at the page's end ({len(raw)} of {size} bytes)")
                values[name] = raw.decode(TEXT_ENCODING.get(), "replace") if serial % 2 else bytes(raw)
                body, cut = end, True
                continue
            if overflow:
                # a live cell whose payload goes on onto an overflow page: this column starts at the page's part's end,
                # or is a number cut by it, so it and the rest are not on the page; the row is kept (the reviewer's
                # D-401 follow-up: a column ending exactly at the boundary, or an integer straddling it, dropped it)
                values[name] = None
                unread.append(name)
                body, cut = end, True
                continue
            return None
        try:
            value = _value(serial, raw)
        except UnicodeDecodeError:
            if not own:
                return None
            value = raw.decode(TEXT_ENCODING.get(), "replace")
            notes.append(f"{name[:80]} is not valid text in the database's encoding")
        if own:
            if isinstance(value, float) and not math.isfinite(value):
                notes.append(f"{name[:80]} is not a finite number")      # never SQLite's own writing, and no JSON number
                value = repr(value)
            values[name] = value
            body += size
            continue
        if isinstance(value, str) and any(ord(c) < 32 and c not in "\t\r\n" for c in value):
            return None
        if isinstance(value, float) and not (value == 0 or 1e-6 <= abs(value) <= 1e18):
            return None                         # NaN, infinities and the like: bytes that are no float a row holds
        values[name] = value
        body += size
    if unread:
        named = ", ".join(c[:80] for c in unread[:20]) + (f" and {len(unread) - 20} more" if len(unread) > 20 else "")
        notes.append(f"{named} not read: " + ("written over since the row was deleted" if freed else
                                                          "on overflow pages, which are not followed"))
    return values, body, notes


def _freeblocks(page: bytes, header_offset: int) -> list[tuple[int, int]]:
    """(start, end) of each freeblock on a b-tree page's chain (its header's bytes 1-2 name the first; each names
    the next, in increasing order). A chain that goes backwards or out of the page ends there."""
    spans, at = [], struct.unpack_from(">H", page, header_offset + 1)[0]
    while at and len(spans) < len(page) // 4:
        if at + 4 > len(page) or (spans and at < spans[-1][1]):
            break
        following, size = struct.unpack_from(">HH", page, at)
        if size < 4 or at + size > len(page):
            break
        spans.append((at, at + size))
        at = following
    return spans


def _freeblock_header(page: bytes, at: int, limit: int) -> int:
    """The end of the freeblock whose header is at `at`, or 0 when those four bytes are none: the next freeblock's
    offset, 0 or past this one, and a size that holds a record and stays before `limit`."""
    if at + 6 > limit:
        return 0
    following, end = page[at] << 8 | page[at + 1], at + (page[at + 2] << 8 | page[at + 3])
    return end if at + 6 <= end <= limit and (not following or end <= following < len(page)) else 0


def _shorter(table: Table, count: int) -> Table:
    """`table` as it was with its first `count` columns: what a row written before ALTER TABLE ADD COLUMN holds."""
    return Table(table.name, table.columns[:count], table.kinds[:count], table.alias)


def _shorter_ones(table: Table) -> list:
    """The forms `table` can have had before columns were added, the widest first: its rowid alias is in each, as such
    a column cannot be added, and a text column, whose value confirms a carved row."""
    least = max(table.kinds.index("text"), table.alias or 0) + 1 if "text" in table.kinds else len(table.columns)
    return [_shorter(table, count) for count in range(len(table.columns) - 1, least - 1, -1)]


def _older_row(page: bytes, at: int, count: int, tables: list[Table], end: int, own: Table | None, left: list,
               overflow: bool = False) -> tuple[Table, dict, int, list] | None:
    """The record at `at`, of `count` values, as a row one of `tables` had before columns were added to it: (table,
    values, the offset after it, notes), or None. Where the page is not known to be that table's (`own`), a guess;
    never a record of the schema (an index's fits a table of a text, a text, a text and a number: autofill). `left`:
    [decodes left], this search's own; a table the serial types rule out costs none."""
    if count == len(MASTER.columns) and _plain_schema(_decode(page, at, MASTER, end, overflow)):
        return None
    serials, cursor = [], at + 1                # a one-byte header length, and as many types as _serial_count found
    while len(serials) < count and cursor < len(page):
        try:
            serial, cursor = varint(page, cursor)
        except IndexError:
            return None
        serials.append(serial)
    for table in tables:
        if len(table.columns) <= count or (table.alias is not None and table.alias >= count) \
                or "text" not in table.kinds[:count] or not all(map(_allowed, table.kinds, serials)):
            continue
        if left[0] <= 0:
            return None
        left[0] -= 1
        short = _shorter(table, count)
        decoded = _decode(page, at, short, end, overflow)
        if decoded is None or not _plausible(decoded[0], short):
            continue
        values, notes = _grown(decoded[0], table, decoded[2])
        if table is not own:
            notes.append("its table is a guess: it has fewer values than any table here has columns")
        return table, values, decoded[1], notes
    return None


def _grown(values: dict, table: Table, notes: list) -> tuple[dict, list]:
    """A shorter form's row as its table's: the columns added since are null, and said to be."""
    later = tuple(table.columns[len(values):])
    return {**values, **dict.fromkeys(later)}, notes + [_later_columns(later)]


def _record_end(page: bytes, at: int) -> int | None:
    """Where the record whose header is at `at` (a one-byte header length: _serial_count) ends by its serial types."""
    cursor, stop, size = at + 1, at + page[at], 0
    while cursor < stop:
        try:
            serial, cursor = varint(page, cursor)
        except IndexError:
            return None
        one = _size(serial)
        if one is None:
            return None
        size += one
    return stop + size if cursor == stop and stop + size <= len(page) else None


def _freeblock_record(page: bytes, at: int, end: int, tables: list[Table], tries: list,
                      exact: bool, own: Table | None = None) -> tuple[Table, dict, int, list] | None:
    """A deleted cell at `at` whose first four bytes SQLite wrote over with a freeblock header (the next freeblock's
    offset, this one's size: [the SQLite file format] 1.6), read from the serial types that follow. Those four bytes
    held the payload length, the rowid and the header's first bytes; with one-byte varints, the header length and
    the first serial type. The record is read where what was lost is known: the header length alone (a rowid of two
    bytes or more), or that and the first column's type when the first column is the rowid alias (always NULL in the
    record). `end` is the freeblock's (_freeblock_header). Only for a table with a text column, whose values confirm
    the record (numbers alone match anywhere), and with `exact` (in unallocated space, where no chain names the
    freeblock) only when _fits_its_freeblock confirms it too. Found by the black-box tests (tests/blackbox, finding
    3): every deleted row but the last one written was lost.

    `own`: the table whose page this is. A row of it from before a column was added has fewer values: tried last, and
    only where the freeblock's size confirms it, as nothing on the page says how many values it had.

    The serial types are read once, not per table, and values only for a table they fit; `tries` ([tables left to
    try]) bounds the rest: a page made of freeblock headers took 22 s, and 32 MiB of them are carved."""
    widest = max((len(t.columns) for t in tables), default=0)
    after, cursor = [], at + 4                  # (serial type, the offset after it), as many as the widest table has
    while len(after) < widest and cursor < end:
        try:
            serial, cursor = varint(page, cursor)
        except IndexError:
            break
        after.append((serial, cursor))
    tries[0] -= 8
    if not any(serial >= 15 and serial % 2 for serial, _ in after):
        return None                             # no text of any length: no table's record (_plausible)
    forms = [(table, exact) for table in tables] + [(short, True) for short in (_shorter_ones(own) if own else ())]
    for table, sized in forms:
        if "text" not in table.kinds:
            continue
        attempts = [([], None)]
        if table.alias == 0:
            attempts.insert(0, ([0], "the first column (the rowid alias) taken as NULL, as SQLite stores it"))
        for lost, why in attempts:
            count = len(table.columns) - len(lost)
            tries[0] -= 1
            if tries[0] <= 0:
                return None
            if not 0 < count <= len(after) or after[count - 1][1] >= end:
                continue
            serials = lost + [serial for serial, _ in after[:count]]
            if not all(map(_allowed, table.kinds, serials)):
                continue
            tries[0] -= DECODE_COST
            decoded = _decode_body(page, serials, after[count - 1][1], table, end, freed=True)
            if decoded is None or not _plausible(decoded[0], table):
                continue
            values, stop, notes = decoded
            if notes and own is not None and table is not own:
                continue                        # on a table's own page, another's row only whole, as a cut piece of
                                                # the page's own fits many a table; and so for a shorter form
            if sized and not _fits_its_freeblock(page, at, stop):
                continue
            notes = [f"its first 4 bytes are a freeblock header SQLite wrote when it was deleted: its rowid is lost"
                     + (f"; {why}" if why else "")] + notes
            if own is not None and sized and table.name == own.name and len(table.columns) < len(own.columns):
                values, notes = _grown(values, own, notes)
                notes.append("how many values it had is told by its size alone")
                table = own
            return table, values, stop, notes
    return None


def _fits_its_freeblock(page: bytes, at: int, after: int) -> bool:
    """Whether the freeblock header at `at` gives the size of the record that ends at `after`: exactly, or with what
    is left made of further freed cells SQLite joined to it, each with its own header, and up to 3 bytes of
    fragments. In unallocated space no chain vouches for a freeblock, so its size must."""
    end = at + struct.unpack_from(">H", page, at + 2)[0]
    while end - after > 3:
        size = struct.unpack_from(">H", page, after + 2)[0]
        if size < 4:
            return False
        after += size
    return 0 <= end - after


def _rowid_before(page: bytes, at: int, record_end: int) -> int | None:
    """The rowid of a cell whose record header starts at `at`: the varint just before it, when the payload length
    before that agrees with the record's size."""
    for size in range(1, 10):
        start = at - size
        if start < 1:
            break
        try:
            rowid, after = varint(page, start)
        except IndexError:
            continue
        if after != at:
            continue
        for length_size in range(1, 10):
            begin = start - length_size
            if begin < 0:
                break
            try:
                payload, end = varint(page, begin)
            except IndexError:
                continue
            if end == start and payload == record_end - at:
                return rowid
    return None


def _serial_count(page: bytes, at: int, widest: int) -> int | None:
    """How many serial types a record header at `at` holds, or None when it is no header (cheap: read once per
    offset, before any table is tried)."""
    if at >= len(page):
        return None                             # a crafted cell pointer, its lengths ending at the page's end
    length = page[at]
    if not 2 <= length <= min(127, 1 + 9 * widest) or at + length > len(page):
        return None                             # a one-byte header length: what a record of up to 126 types has
    count, cursor, end = 0, at + 1, at + length
    while cursor < end:
        while page[cursor] & 0x80 and cursor < end - 1:
            cursor += 1
        cursor += 1
        count += 1
    return count if cursor == end else None


def _plausible(values: dict, table: Table) -> bool:
    """A carved record: one with a value, and some text when its table has text columns (an all-NULL or text-less
    header matches by chance in any run of small bytes). A table with no text column needs its rowid confirmed too."""
    if all(v is None for v in values.values()):
        return False
    texts = [v for v, kind in zip(values.values(), table.kinds) if kind == "text"]
    return not texts or any(isinstance(v, str) and v.strip() for v in texts)


def _plain_schema(decoded: tuple | None) -> bool:
    """Whether a decoded cell is a sqlite_master record as SQLite writes one, read to its end: nothing else is in it."""
    if decoded is None or decoded[2]:
        return False
    values, sql = decoded[0], decoded[0].get("sql")
    return (values.get("type") in ("table", "index", "view", "trigger")
            and (str(sql).upper().startswith("CREATE ") if sql is not None else values["type"] == "index")
            and not re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "".join(v for v in values.values() if isinstance(v, str))))


def _schema_cell(page: bytes, at: int, end: int, overflow: bool) -> bool:
    """Whether a cell in use on a page of sqlite_master's is its record: a statement may go on on overflow pages."""
    decoded = _decode(page, at, MASTER, end, overflow)
    return _plain_schema((*decoded[:2], []) if decoded is not None and overflow else decoded)


def _perhaps_schema(values: dict, table: Table) -> list:
    """The note of a record that was given to a table of five columns (or of more, the others without a value) and may
    be one of sqlite_master, on a page that is not known to be the table's. Said, not left out: a table can hold such
    rows. One cut at its page's end, or whose start is written over, too: SQLite leaves such copies when it moves its
    list about, unless it was built to wipe what it deletes (Apple's is), and they came with no word of it."""
    row = [values.get(name) for name in table.columns]
    kind, sql = (row[0], row[4]) if len(row) >= len(MASTER.columns) else (None, None)
    made = isinstance(sql, str) and sql.upper().startswith("CREATE ")
    if any(v is not None for v in row[5:]) or not (kind in ("table", "index", "view", "trigger") and (made or sql is None)
                                                   or kind is None and made):
        return []
    return ["it may be no row of this table but one of sqlite_master, SQLite's own list of tables and indexes"]


def _whole_record(page: bytes, at: int, payload: int, end: int, left: list | None = None) -> bool:
    """Whether a cell's payload at `at` is a record whose header's types add up to the payload's length. Such a cell
    of a table not known here (sqlite_master's own, or one not read) was carved for deleted rows, and a piece of a
    CREATE TABLE statement was given as a deleted row of a table with one text column (2026-12-23). `left` ([header
    bytes]) is charged for what is read, a record or not."""
    left = [len(page)] if left is None else left
    start = cursor = at
    try:
        size, cursor = varint(page, at)
        stop, total = at + size, size
        if size < 2 or stop > end or size > 9 + 9 * MAX_COLUMNS:
            return False
        while cursor < stop:
            serial, cursor = varint(page, cursor)
            length = _size(serial)
            if length is None or total + length > payload:
                return False
            total += length
    except IndexError:
        return False
    finally:
        left[0] -= max(1, cursor - start)
    return cursor == stop and total == payload


def _mislabelled(page: bytes, base: int, known) -> bool:
    """Whether a page that by its first byte is an index's, or one that only leads to others, has a cell in use that is a
    whole row of a table and no index's: that byte is the evidence's to edit, and hid every row of the page. `known`: the
    numbers of the database's pages."""
    if len(page) < base + 12 or page[base] not in (0x02, 0x05, 0x0A):
        return False
    before, left = 4 if page[base] == 0x02 else 0, [8 * len(page)]
    for array in (8, 12):                       # a leaf's cell pointers begin at 8, whatever its first byte says now
        pointers = _pointers(page, base + array, base)
        if array == 8 and page[base] != 0x0A and struct.unpack_from(">I", page, base + 8)[0] in known:
            pointers = pointers[2:]             # the page its last child is, as an interior page has it there
        for pointer in pointers:
            if left[0] <= 0:                    # cells that do not overlap take half of that at most: a crafted page
                return True
            try:
                payload, after = varint(page, pointer)
                _, at = varint(page, after)
                size, record = varint(page, pointer + before)
            except IndexError:
                left[0] -= 1
                continue
            if payload >= 2 and _whole_record(page, at, payload, len(page), left) and (page[base] == 0x05 or not _whole_record(
                    page, record, size, len(page), left)):
                return True
        if page[base] == 0x0A:
            break
    return False


def page_records(page: bytes, number: int, tables: list[Table], header_offset: int = 0, budget: list | None = None,
                 tries: list | None = None, passed_by: list | None = None, schema_page: bool = False,
                 owner: tuple | None = None, current: bool = True, older: list | None = None, follow=None,
                 unread: dict | None = None, guess: str | None = None, misfit: bool = False):
    """(values, table, rowid, live?, offset, notes) of each record a page holds. A table-leaf page (0x0D): its live
    cells by the pointer array, then any other record header in the rest of it. An interior or index page: none. Any
    other page (a freelist page, whose header is written over, or bytes no b-tree page has): records carved from its
    first byte. `passed_by` gets (page, bytes) of each cell in use of no table known, not searched for deleted rows;
    `schema_page`: a leaf of sqlite_master, whose own records are not told of. `owner`: (name, Table or None) of the
    table whose b-tree the page is in, by its root page. Its cells in use are that table's rows and no other's: they
    were given to the first table they fitted, so the rows of a table `received` came back as those of a table `sent`
    with the same columns (2026-12-23). In an earlier copy of the page (not `current`), and for deleted rows, that
    table is tried first. `follow` (_follower) reads the overflow pages of a cell of the table's whose column types go
    on there; `unread` gets, by table's name, [how many cells in use of `owner`'s gave no row, the first rowids].
    `guess`: why the cells in use of this page may be rows of another table than its owner: those that do not fit it are tried as any table's, and say so.
    `misfit`: a page whose first byte says it holds no rows, though what else is known of it does not bear that out: carved."""
    name, own = owner or (None, None)
    if own is not None:
        tables = [own] + [t for t in tables if t is not own]
    if tries is None:
        tries = [MAX_HEADER_TRIES]
    older = [MAX_OLDER_DECODES] if older is None else older
    base = header_offset
    if len(page) < base + 8 or page[base] in (0x02, 0x05, 0x0A) and not misfit:
        return
    cells = struct.unpack_from(">H", page, base + 3)[0] if page[base] == 0x0D else 0
    if page[base] != 0x0D:
        base = header_offset - 8                # no pointer array: carved from the start
    live_spans, found, pointers = [], 0, set()
    strangers: dict = {}            # cells in use that no table given reads: pointer -> (at, payload, local, cell_end)
    for k in range(min(cells, (len(page) - base - 8) // 2)):
        pointer = struct.unpack_from(">H", page, base + 8 + 2 * k)[0]
        if pointer in pointers:                 # the same cell again: a crafted page's, read once
            continue
        pointers.add(pointer)
        try:
            payload, after = varint(page, pointer)
            rowid, at = varint(page, after)
        except IndexError:
            continue
        local, used = _on_page(page, at, payload)
        cell_end = min(len(page), at + local + (4 if local < payload else 0))     # the overflow page's number
        # an earlier copy of the page may have been another table's: a table it fits whole comes before the present
        # owner with columns left over
        # sqlite_master's own records fit a table of five columns too: they came back as its live rows. Any other cell of
        # its pages is tried: a page of rows can be hung under the schema's by who made the file
        listed = current and schema_page and _schema_cell(page, at, min(len(page), at + local), local < payload)
        tried = [] if listed else \
            [(own, True)] + ([(t, False) for t in tables if t is not own] if guess else []) if own is not None and current else \
            [(t, False) for t in tables] + ([(own, True)] if own is not None else [])
        whole = _followed(page, at, local, payload, follow, used) if own is not None and current else None
        for table, short in tried:
            decoded = _decode(page, at, table, min(len(page), at + local), local < payload, short=short,
                              own=short and current) if whole is None or table is not own else \
                _decode(whole, 0, table, len(whole), len(whole) < payload, short=True, own=True)
            if decoded is not None:
                values, end, notes = decoded
                if table.alias is not None:
                    values[table.columns[table.alias]] = rowid
                if not (short and current):
                    notes = notes + _perhaps_schema(values, table)
                    if guess and current:
                        notes = notes + [guess]
                # up to its last value: what a cell claims past that is no value of the row, and is searched
                live_spans.append((pointer, cell_end if whole is not None and table is own or end >= at + local else end))
                yield values, table, rowid, True, pointer, notes + _in_kept(page, cell_end)
                found += 1
                break
        else:
            # a page no table has now, or an earlier copy: its cells may be older than a column of their table
            count = _serial_count(page, at, MAX_COLUMNS) if (own is None or guess or not current) and not listed else None
            hit = _older_row(page, at, count, tables, min(len(page), at + local), None, older, local < payload) \
                if count and _record_end(page, at) == at + payload else None
            if hit is None:
                if own is not None and current and unread is not None:
                    count = unread.setdefault(name, [0, []])
                    count[0] += 1
                    if count[0] <= 10:
                        count[1].append(rowid)
                strangers[pointer] = (at, payload, local, cell_end)
                continue
            table, values, end, notes = hit
            if guess and current:
                notes = notes + [guess]
            if table.alias is not None:
                values[table.columns[table.alias]] = rowid
            live_spans.append((pointer, max(end, cell_end)))
            yield values, table, rowid, True, pointer, notes + _in_kept(page, cell_end)
            found += 1
    pointers_end = base + 8 + 2 * cells
    at = pointers_end
    if budget is not None:                      # [bytes left]: the free space carved, across all pages
        if budget[0] <= 0:
            return
        budget[0] -= len(page) - at
    by_count: dict = {}
    for table in tables:
        by_count.setdefault(len(table.columns), []).append(table)
    widest = max(by_count, default=0)
    freed, content = [], 0
    if page[header_offset] == 0x0D:
        freed = _freeblocks(page, header_offset)
        # where the cells begin; from the pointer array to there is unallocated. A cell deleted beside it joins it,
        # and SQLite (3.40.1 does, 3.51.0 does not) first writes a freeblock header over its first four bytes
        content = min(struct.unpack_from(">H", page, header_offset + 5)[0] or 65536, len(page))
    # A whole record in use, of a table not known here: nothing deleted is inside it. The bytes are the evidence's, so
    # it must lie as SQLite lays a cell, in the content area and over no freeblock or other cell, and one that is not
    # plainly a schema record is told of (the commit security review of dca6589b). Cells that do not overlap hold a
    # page's bytes at most: so many bytes of headers are read, failed ones counted, and the cells left are searched
    if strangers and content >= pointers_end:
        taken = sorted(live_spans + freed)
        reach, k, left = 0, 0, [len(page)]
        for pointer in sorted(strangers):
            if left[0] <= 0:
                break
            at_record, payload, local, cell_end = strangers[pointer]
            while k < len(taken) and taken[k][0] <= pointer:
                reach, k = max(reach, taken[k][1]), k + 1
            if pointer < max(content, reach) or (k < len(taken) and taken[k][0] < cell_end) \
                    or not _whole_record(page, at_record, payload, min(len(page), at_record + local), left):
                reach = max(reach, pointer + 1)
                continue
            reach = cell_end
            live_spans.append((pointer, cell_end))
            if passed_by is not None and not (schema_page and _plain_schema(_decode(
                    page, at_record, MASTER, min(len(page), at_record + local), local < payload))):
                passed_by.append((number, cell_end - pointer, name))
    live_spans.sort()
    span = block = 0                            # `at` only grows: each span is looked at once
    while at < len(page) - 2:
        while span < len(live_spans) and live_spans[span][1] <= at:
            span += 1
        if span < len(live_spans) and live_spans[span][0] <= at:
            at = live_spans[span][1]
            continue
        while block < len(freed) and freed[block][1] <= at:
            block += 1
        inside = freed[block][1] if block < len(freed) and freed[block][0] <= at else None
        # a freeblock header by its own four bytes, on the page's chain or left in unallocated space: looked at once
        # per offset, before any table is tried (pages of zeros, and of anything, are carved byte by byte)
        freeblock_end = _freeblock_header(page, at, content if inside is None else inside) if tries[0] > 0 else 0
        if freeblock_end:
            hit = _freeblock_record(page, at, freeblock_end, tables, tries, exact=inside is None, own=own)
            if hit is not None:
                table, values, stop, notes = hit
                if table.alias is not None:
                    values[table.columns[table.alias]] = None
                yield values, table, None, False, at, notes + _perhaps_schema(values, table) + _in_kept(page, stop)
                found += 1
                at = stop
                continue
        count = _serial_count(page, at, widest)
        for table in by_count.get(count, ()):      # only tables with as many columns as the header has types
            decoded = _decode(page, at, table, len(page))
            if decoded is None:
                continue
            values, end, notes = decoded
            if not _plausible(values, table):
                continue
            rowid = _rowid_before(page, at, end)
            if rowid is None and "text" not in table.kinds:
                continue                        # numbers alone match anywhere: only a cell whose lengths agree
            if table.alias is not None:
                values[table.columns[table.alias]] = rowid
            yield values, table, rowid, False, at, notes + _perhaps_schema(values, table) + _in_kept(page, end)
            found += 1
            at = end - 1
            break
        else:
            # a row from before a column was added: of the page's own table, or on a page no table has, of any with
            # more columns. Only a cell whose own lengths agree
            end = _record_end(page, at) if count and count < widest and older[0] > 0 else None
            rowid = _rowid_before(page, at, end) if end is not None else None
            hit = _older_row(page, at, count, [own] if own is not None else tables, len(page), own, older) \
                if rowid is not None else None
            if hit is not None:
                table, values, _, notes = hit
                if table.alias is not None:
                    values[table.columns[table.alias]] = rowid
                yield values, table, rowid, False, at, notes + _perhaps_schema(values, table) + _in_kept(page, end)
                found += 1
                at = end - 1
        at += 1


def _header_ends(page: bytes, at: int, local: int, payload: int) -> bool:
    """Whether a record's list of column types, at its front, ends within the `local` bytes its cell's page has."""
    try:
        return local >= payload or varint(page, at)[0] <= local
    except IndexError:
        return True


def _followed(page: bytes, at: int, local: int, payload: int, follow, used: int) -> bytes | None:
    """The record at `at` with its overflow pages' part, where its column types go on there: a page keeps as few as 39
    bytes of a long row (of 512-byte pages; 489 of 4096), and with a table of more columns the row was given by nobody.
    None: its types are all here (its values that are not are said to be cut)."""
    if follow is None or _header_ends(page, at, local, payload) or at + local + 4 > len(page):
        return None
    return page[at:at + local] + follow(struct.unpack_from(">I", page, at + local)[0], payload - local, used)


def _follower(pages: dict, left: list):
    """A function that gives the bytes of a chain of overflow pages, from its first page's number, how many they are,
    and how much of a page is used; fewer when the chain breaks, or `left` ([bytes to read]) is used up."""
    def follow(number: int, wanted: int, used: int) -> bytes:
        parts, visited = [], set()
        while wanted > 0 and number in pages and number not in visited and left[0] > 0:
            visited.add(number)
            left[0] -= len(pages[number])
            parts.append(pages[number][4:min(used, 4 + wanted)])
            wanted -= len(parts[-1])
            number = struct.unpack_from(">I", pages[number])[0]
        return b"".join(parts)
    return follow


def _schema_rows(pages: dict, number: int, steps: list, left: list):
    """The values of each sqlite_master record in use on its leaf `number`, one too long for the page followed onto its
    overflow pages, as far as a statement is parsed: a table whose CREATE TABLE goes on there was not known, and none
    of its rows given (512-byte pages, or a statement of some thousand characters). `left`: [bytes to read], as a
    crafted page's cells can lie over each other."""
    page, base = pages[number], 100 if number == 1 else 0
    if len(page) < base + 8 or page[base] != 0x0D:
        return
    cells = min(struct.unpack_from(">H", page, base + 3)[0], (len(page) - base - 8) // 2)
    for pointer in dict.fromkeys(struct.unpack_from(f">{cells}H", page, base + 8)):
        try:
            payload, at = varint(page, pointer)
            at = varint(page, at)[1]
        except IndexError:
            continue
        local, used = _on_page(page, at, payload)
        if left[0] <= 0:
            return
        left[0] -= min(payload, 4 * MAX_SQL) + 64
        record = page[at:at + local]
        wanted = min(payload, 4 * MAX_SQL)
        if local < payload and at + local + 4 <= len(page):
            following, visited = struct.unpack_from(">I", page, at + local)[0], set()
            while following in pages and following not in visited and len(record) < wanted and steps[0] > 0:
                steps[0] -= 1
                visited.add(following)
                record += pages[following][4:used]
                following = struct.unpack_from(">I", pages[following])[0]
            record = record[:payload]
        decoded = _decode(record, 0, MASTER, len(record), len(record) < payload, own=True)
        if decoded is not None:
            yield decoded[0]


def _index_pages(pages: dict, root: int, seen: set, steps: list) -> set:
    """The pages of the index b-tree at `root` (0x0A leaves and 0x02 interior ones, which both hold rows of a WITHOUT
    ROWID table), entered and bounded as _leaves is."""
    found, stack = set(), [root]
    while stack and steps[0] > 0:
        steps[0] -= 1
        number = stack.pop()
        page = pages.get(number)
        if number in seen or page is None or number == 1 or len(page) < 12 or page[0] not in (0x02, 0x0A):
            continue
        seen.add(number)
        found.add(number)
        if page[0] == 0x02:
            children = [struct.unpack_from(">I", page, 8)[0]]
            for pointer in _pointers(page, 12)[:max(steps[0], 0)]:
                if pointer + 4 <= len(page):
                    children.append(struct.unpack_from(">I", page, pointer)[0])
            steps[0] -= len(children)
            stack += [child for child in children if child not in seen]
    return found


def _pointers(page: bytes, header: int, base: int = 0) -> list:
    """A page's cell pointers, each once, in order. `base`: where its b-tree header is (100 on page 1)."""
    cells = min(struct.unpack_from(">H", page, base + 3)[0], (len(page) - header) // 2)
    return list(dict.fromkeys(struct.unpack_from(f">{cells}H", page, header)))


def index_records(page: bytes, table: Table, current: bool, missed: list, follow=None):
    """(values, table, None, live, offset, notes), as page_records gives, of each cell in use on a page of a WITHOUT
    ROWID table's b-tree. `current`: the page is the table's now; an earlier copy of it may have been another index's,
    so its rows must fit the table whole, and say that they may be another's. `missed`: [cells not read]."""
    if len(page) < 12 or page[0] not in (0x02, 0x0A):
        return
    interior, left = page[0] == 0x02, 4 * len(page)         # cells do not overlap: a crafted page's are not all read
    for pointer in _pointers(page, 12 if interior else 8):
        if left <= 0:
            missed[0] += current
            continue
        try:
            payload, at = varint(page, pointer + (4 if interior else 0))
        except IndexError:
            missed[0] += current
            continue
        local, used = _on_page(page, at, payload, index=True)
        left -= local
        whole = _followed(page, at, local, payload, follow, used) if current else None
        decoded = _decode(page, at, table, min(len(page), at + local), local < payload, short=current, own=current) \
            if whole is None else _decode(whole, 0, table, len(whole), len(whole) < payload, short=True, own=True)
        if decoded is None:
            missed[0] += current
            continue
        values, _, notes = decoded
        if not current:
            notes = notes + ["read from an earlier copy of a page that is this table's now: it may be another's"]
        yield {name: values[name] for name in table.declared}, table, None, True, pointer, notes + _in_kept(
            page, at + local + (4 if local < payload else 0))


def _index_cell(page: bytes, at: int, columns: set) -> tuple[int, int, int] | None:
    """(where its record is, the bytes of it here, its payload's length) when a whole index cell lies at `at`: a
    payload length, and a record of so many `columns` whose types add up to it."""
    try:
        payload, record = varint(page, at)
        if not (record < len(page) and 3 <= payload and 2 <= page[record] <= 127 and page[record] <= payload):
            return None
    except IndexError:
        return None
    local, _ = _on_page(page, record, payload, index=True)
    if record + local > len(page) or _serial_count(page, record, max(columns, default=0)) not in columns \
            or not _whole_record(page, record, payload, record + local):
        return None
    return record, local, payload


def _serials_of(size: int, kind: str, width: int) -> list:
    """The serial types of values of `size` bytes a column of `kind` may hold, each a varint of `width` bytes."""
    fixed = {0: [0, 8, 9], 1: [1], 2: [2], 3: [3], 4: [4], 6: [5], 8: [6, 7]}.get(size, [])
    found = fixed + ([12 + 2 * size, 13 + 2 * size] if size else [])        # no empty text: nothing would show it
    return [s for s in found if _allowed(kind, s) and (s < 128) == (width == 1) and s < 1 << 14]


def _whole_columns(page: bytes, at: int, table: Table, end: int) -> tuple[list, list]:
    """The columns of the record at `at` whose values end before `end`, in the order they are stored, and every
    column's serial type."""
    cursor, body, whole, serials = at + 1, at + page[at], [], []
    for name in table.columns:
        serial, cursor = varint(page, cursor)
        serials.append(serial)
        body += _size(serial) or 0
        if body <= end:
            whole.append(name)
    return whole, serials


def _types_of(value) -> tuple:
    """The serial types SQLite may write `value` with: a number by its size, a text or blob by its length."""
    if value is None or isinstance(value, float):
        return (0,) if value is None else (7,)
    if isinstance(value, int):
        size = next((n for n, bytes_ in enumerate((1, 2, 3, 4, 6), 1) if -(1 << 8 * bytes_ - 1) <= value < 1 << 8 * bytes_ - 1), 6)
        return (size, 8 + value) if value in (0, 1) else (size,)
    text = isinstance(value, str)
    return (12 + text + 2 * len(value.encode(TEXT_ENCODING.get(), "replace") if text else value),)


def _same_as_known(values: dict, whole: list, serials: list, table: Table, known: dict, types: list) -> bool:
    """Whether a row whose end is written over agrees with a known one in all that is left of it: the columns still
    whole, the beginning of the one that is cut, and the type of every one, which tells a text's length: `types`, the known
    row's (_types_of), worked out once for it and compared first."""
    if not all(serial in one for serial, one in zip(serials, types)) or any(repr(known.get(c)) != repr(values[c]) for c in whole):
        return False
    cut = table.columns[len(whole)] if len(whole) < len(table.columns) else None
    left, full = values.get(cut), known.get(cut)
    if left is None:
        return True                         # a number, or nothing of it is left
    if isinstance(left, str):
        left = left.rstrip("\ufffd")        # a character cut in two
    return isinstance(full, type(left)) and full.startswith(left)


def _index_freeblock(page: bytes, at: int, end: int, table: Table, tries: list) -> list[dict]:
    """The rows a deleted cell of a WITHOUT ROWID table's leaf may have been, from its freeblock (`at` to `end`).
    Its first four bytes are written over: its payload's length, which the freeblock's size gives, its header's, and
    the types of its first values: two of one byte, one and the first half of another, one of two, or, with a longer
    payload, one or the first half of one. What the types not lost leave of the size is those values': every way to share it out is tried."""
    rows = []
    for length in (1, 2):
        payload = end - at - length
        if (payload < 128) != (length == 1) or payload > _local_size(payload, len(page), index=True):
            continue
        for shape in ([1, 1], [1, 2], [2]) if length == 1 else ([1], [2]):
            if len(table.columns) < len(shape):
                continue
            first = cursor = at + length + 1                    # where the types began
            cursor += sum(shape)
            serials = []
            try:
                while len(serials) < len(table.columns) - len(shape) and cursor < end:
                    serial, cursor = varint(page, cursor)
                    serials.append(serial)
            except IndexError:
                continue
            sizes = [_size(s) for s in serials]
            tries[0] -= 4
            if len(serials) < len(table.columns) - len(shape) or None in sizes:
                continue
            left = payload - (cursor - first) - 1 - sum(sizes)
            if left < 0 or not all(map(_allowed, table.kinds[len(shape):], serials)):
                continue
            for one in (range(left + 1) if len(shape) == 2 else [left]):
                shares = [one, left - one][:len(shape)]
                for lost in itertools.product(*map(_serials_of, shares, table.kinds, shape)):
                    if lost[0] == 0 or sum(shape) > 3 - length and lost[-1] & 0x7F != page[at + 4]:
                        continue                                # a key's value is never NULL; the half that is left
                    tries[0] -= DECODE_COST
                    if tries[0] <= 0:
                        return []
                    decoded = _decode_body(page, [*lost, *serials], cursor, table, end, freed=True)
                    if decoded is not None and decoded[1] == end and not decoded[2] and _plausible(decoded[0], table):
                        rows.append(decoded[0])
                        tries[0] -= len(table.columns)          # what is kept is paid for too
    return rows


def _told(rows: list[dict], columns: list) -> tuple[dict, list]:
    """One row for all that a deleted cell may have been: a value they agree on, and None with what it may be."""
    values = {c: rows[0][c] if all(repr(r[c]) == repr(rows[0][c]) for r in rows) else None for c in columns}
    notes = ["SQLite wrote over the types of its first value or two when it was deleted; read by the size of its freed "
             "space: where a later row took part of that, these values are wrong"]
    open_ones = [c for c in columns if any(repr(r[c]) != repr(rows[0][c]) for r in rows)]
    if open_ones:
        shown = list(dict.fromkeys(", ".join(f"{c[:80]} {str(r[c])[:200]!r}" if isinstance(r[c], str) else
                                             f"{c[:80]} {str(r[c])[:80]}" for c in open_ones) for r in rows))
        both = next((r for r in rows if len(open_ones) == 2 and all(isinstance(r[c], str) for c in open_ones)), None)
        if both is not None and len(shown) > 4:
            first, second = [c for c in both if c in open_ones]         # in the order they are stored
            notes.append(f"{first[:80]} and then {second[:80]} are together {(both[first] + both[second])[:400]!r}: where one ends "
                         f"is not known")
        else:
            notes.append("it may have been " + "; or ".join(shown[:4]) + (f"; or {len(shown) - 4} more" if len(shown) > 4 else ""))
    return values, notes


def _free_pages(pages: dict, steps: list) -> set:
    """The pages on SQLite's list of free ones (page 1, offset 32: the first trunk page, each naming the next and its
    leaves)."""
    free: set = set()
    number = struct.unpack_from(">I", pages[1], 32)[0] if len(pages.get(1, b"")) >= 36 else 0
    trunks: set = set()
    while number and number not in trunks and number in pages and steps[0] > 0:
        page = pages[number]
        trunks.add(number)
        number, count = struct.unpack_from(">II", page, 0)
        count = min(count, len(page) // 4 - 2)
        steps[0] -= 1 + count
        free.update(n for n in struct.unpack_from(f">{count}I", page, 8) if n in pages)
    return free | trunks


def index_deleted(page: bytes, tables: list[Table], loose: str | None, budget: list, tries: list, partly: list,
                  cuts: list):
    """(values, table, None, live, offset, notes) of the rows of WITHOUT ROWID `tables` on a page: the deleted ones
    of the one table whose page it is (`loose` None), or, on a page no table or index has (`loose` says what is known of
    it), those in its pointer array and any whole cell besides. There a row is told by its columns alone, and an
    index's entries look the same, which is said.
    `partly` gets (offset, table, the rows it may be) of each deleted cell whose first types are written over: a table's
    own pages only, as nothing else says whose it was. `cuts` gets (offset, table, values, notes, the columns not
    written over, the types) of each one whose end is: often a copy of a row still in use, left where it lay before."""
    if len(page) < 12 or budget[0] <= 0:
        return
    budget[0] -= len(page)
    leaf, interior = page[0] == 0x0A, page[0] == 0x02
    owned = loose is None
    guess = [] if owned else [f"{loose}, its table told by its columns alone: it may be an entry of an index, or another "
                              f"table's"]
    columns, spans = {len(t.columns) for t in tables}, []

    def row(cell: tuple, end: int):
        at, local, payload = cell
        for table in tables:
            decoded = _decode(page, at, table, end, end < at + payload, freed=end < at + local)
            if decoded is not None and _plausible(decoded[0], table):
                return {c: decoded[0][c] for c in table.declared}, table, decoded[2] + guess
        return None
    at, content = 8, len(page)
    if leaf or interior:
        pointers = _pointers(page, 12 if interior else 8)
        at = (12 if interior else 8) + 2 * len(pointers)
        for pointer in pointers:
            cell = _index_cell(page, pointer + (4 if interior else 0), columns)
            if cell is None:
                continue
            spans.append((pointer, cell[0] + cell[1] + (4 if cell[1] < cell[2] else 0)))
            found = None if owned else row(cell, cell[0] + cell[1])
            if found:
                yield found[0], found[1], None, True, pointer, found[2]
        content = min(struct.unpack_from(">H", page, 5)[0] or 65536, len(page))
    spans.sort()
    freed = _freeblocks(page, 0) if leaf else []
    span = block = 0
    while at < len(page) - 3:
        while span < len(spans) and spans[span][1] <= at:
            span += 1
        if span < len(spans) and spans[span][0] <= at:
            at = spans[span][1]
            continue
        cell = _index_cell(page, at, columns)
        if cell:
            # up to a row in use, or another whole cell inside it: written there since
            stop = min(cell[0] + cell[1], spans[span][0] if span < len(spans) else len(page))
            tries[0] -= stop - at
            stop = next((e - (4 if interior else 0) for e in range(cell[0] + page[cell[0]] + (4 if interior else 0), stop - 3)
                         if _index_cell(page, e, columns)), stop) \
                if tries[0] > 0 else stop
            found = row(cell, stop)
            if found and stop < cell[0] + cell[1]:
                tries[0] -= 4 * len(found[1].columns)
                if tries[0] > 0:
                    cuts.append((at, found[1], found[0], found[2], *_whole_columns(page, cell[0], found[1], stop)))
                at = max(at + 1, stop)
                continue
            if found:
                yield found[0], found[1], None, False, at, found[2]
                at = max(at + 1, stop)
                continue
        if owned and leaf and tries[0] > 0:
            while block < len(freed) and freed[block][1] <= at:
                block += 1
            inside = freed[block][1] if block < len(freed) and freed[block][0] <= at else None
            limit = content if inside is None else inside
            end = _freeblock_header(page, at, limit)
            if end and inside is None and end < limit and not (_index_cell(page, end, columns)
                                                               or _freeblock_header(page, end, limit)):
                end = 0                         # no chain vouches for it here: an old pointer array looks the same
            if end:
                # freed cells side by side are joined under the first one's header: this one ends where the next
                # begins, whole or with its own old header
                tries[0] -= end - at
                ends = [e for e in range(at + 5, end - 3) if _freeblock_header(page, e, end) or _index_cell(page, e, columns)]
                for stop in [*ends[:8], end]:
                    rows = _index_freeblock(page, at, stop, tables[0], tries)
                    if rows:
                        partly.append((at, tables[0], rows))
                        at = stop - 1
                        break
        at += 1


@dataclass
class LeftFrame:
    """A frame of a -wal that is not of the database now."""
    frame: int
    number: int                         # its page
    page: bytes
    restarts: int                       # how many times the log was started again after it; 0: since the last one
    committed: bool                     # whether its transaction's end follows it there
    said: list                          # what is known of it, for the notes of its rows


@dataclass
class WalParts:
    frames: list = field(default_factory=list)      # (frame, page number, page) in effect, as SQLite takes them
    left: list = field(default_factory=list)        # LeftFrame, in the log's order
    unread: str | None = None                       # what of the -wal is in neither


def _checksum(data: bytes, before: tuple, order: str) -> tuple:
    """The -wal's running checksum over `data` (a multiple of 8 bytes), from the two words `before` it."""
    one, two = before
    words = struct.unpack(f"{order}{len(data) // 4}I", data)
    for a, b in zip(words[::2], words[1::2]):
        one = (one + a + two) & 0xFFFFFFFF
        two = (two + b + one) & 0xFFFFFFFF
    return one, two


def _headless(wal: bytes, size: int | None) -> tuple | None:
    """(page size, byte order, where a frame starts, how many are before it) of a -wal whose header is lost: the first two
    frames one after the other, of a run, of which the second's checksum runs on from the first's. That is no chance: 64
    bits. `size` is the page size the database gives, tried first."""
    for size in dict.fromkeys([size] * (size in PAGE_SIZES) + PAGE_SIZES):
        step = 24 + size
        for before in range(LOST_START // step + 1):
            at = 32 + before * step
            one, two = wal[at:at + 24], wal[at + step:at + 2 * step]
            if len(two) < step:
                break
            if not any(one[8:16]) or one[8:16] != two[8:16] or not any(one[:4]) or not any(two[:4]):
                continue
            for order in "<>":
                if struct.pack(">2I", *_checksum(two[24:], _checksum(two[:8], struct.unpack(">2I", one[16:]), order),
                                                 order)) == two[16:24]:
                    return size, order, at, before
    return None


def wal_parts(wal: bytes | None, page_size: int | None = None) -> WalParts:
    """A -wal's frames, by the format's own rules ([the SQLite file format] 4.1). In effect: from the first on, each with
    the header's salts and a checksum that runs on from the one before it, up to the last that ends a transaction (its commit
    size is not 0). When everything in the log is in the database, SQLite starts it again from the front: it adds one
    to the first salt, takes the second at random, and writes over what is there. So what follows the frames in effect
    is from before, the further on the older, and each restart back has a first salt one lower. Those frames are given
    apart: their pages were the database's once. So are frames of this run that were never committed, or follow one
    whose checksum does not run on (a transaction rolled back, then written over in part): SQLite uses none of them. A
    transaction that writes a frame of its own again leaves the salts and checksum of its frames as zeros until it is
    committed: such a frame is one that never was. Where the header is lost, SQLite uses none of the log: its frames are found
    by their checksums and given apart (_headless; `page_size`: the database's)."""
    wal = wal or b""
    if not wal.strip(b"\0"):
        return WalParts()               # no bytes, or zeros only: nothing was logged
    parts = _parts_by_header(wal)
    if not parts.frames and not parts.left and (found := _headless(wal, page_size)):
        size, order, at, skipped = found
        parts = _parts_from(wal, size, order, wal[at + 8:at + 16], None, at, skipped)
        lost = (f"its -wal's header is damaged, so SQLite uses none of it: {len(parts.left)} frame(s) found by their checksums, "
                f"pages of {size} bytes" + (f", after {skipped} that could not be told" if skipped else "")
                + ". Their rows are given as older, though they can be newer than the file's")
        parts.unread = f"{lost}; {parts.unread}" if parts.unread else lost
    return parts


def _parts_by_header(wal: bytes) -> WalParts:
    """wal_parts() of a log as its header describes it."""
    if len(wal) < 32 or struct.unpack(">I", wal[:4])[0] not in WAL_MAGIC:
        return WalParts(unread=f"its -wal ({len(wal)} bytes) was not read: it does not begin with a -wal's header")
    size = struct.unpack(">I", wal[8:12])[0]
    size = 65536 if size == 1 else size
    if size < 512 or size > 65536 or size & (size - 1):
        return WalParts(unread=f"its -wal ({len(wal)} bytes) was not read: the page size it gives, {size}, is not one "
                               f"SQLite uses")
    order, salts = "<" if wal[3] == 0x82 else ">", wal[16:24]
    before = _checksum(wal[:24], (0, 0), order)
    return _parts_from(wal, size, order, salts, before if struct.pack(">2I", *before) == wal[24:32] else None, 32, 0)


def _parts_from(wal: bytes, size: int, order: str, salts: bytes, before: tuple | None, at: int, skipped: int) -> WalParts:
    """The frames from byte `at` on, `skipped` before it. `before`: the header's checksum, None where that does not hold."""
    header_holds, before = before is not None, before or (0, 0)
    parts, found = WalParts(), []       # found: (number, commit, restarts, runs on from the frame before, page)
    step, last, second = 24 + size, 0, salts[4:]
    while at + step <= len(wal) and len(found) < MAX_PAGES:
        number, commit, first = struct.unpack(">3I", wal[at:at + 12])
        unmarked = any(salts) and not any(wal[at + 8:at + 24])     # of the run of the frame before it, or an earlier one
        restarts = last if unmarked else (struct.unpack(">I", salts[:4])[0] - first) & 0xFFFFFFFF
        # never younger than the frame before, nor two second salts for one first
        if not number or not unmarked and (restarts > 1 << 31 or restarts < last or (restarts == last) != (
                wal[at + 12:at + 16] == second)):
            break
        page = wal[at + 24:at + step]
        runs_on = (header_holds if not found else restarts == last) and struct.pack(
            ">2I", *_checksum(page, _checksum(wal[at:at + 8], before, order), order)) == wal[at + 16:at + 24]
        found.append((number, 0 if unmarked else commit, restarts, runs_on, page))
        before = struct.unpack(">2I", wal[at + 16:at + 24])
        last, second = restarts, second if unmarked else wal[at + 12:at + 16]
        at += step
    effective = 0
    for n, (_, commit, restarts, runs_on, _) in enumerate(found, 1):
        if restarts or not runs_on:
            break
        effective = n if commit else effective
    parts.frames = [(n, number, page) for n, (number, _, _, _, page) in enumerate(found[:effective])]
    ended = False                       # whether a commit follows, in the frames that run on from this one
    for n in range(len(found) - 1, effective - 1, -1):
        number, commit, restarts, runs_on, page = found[n]
        if n + 1 == len(found) or not found[n + 1][3]:
            ended = False
        ended = ended or bool(commit)
        said = [f"from before the -wal was last started again ({restarts} time(s) since)" if restarts else
                "in a frame of the -wal that SQLite does not use"]
        if not ended:
            said.append("its transaction has no commit there: rolled back, not finished, or its end written over, so it may "
                        "never have been in the database")
        if not runs_on:
            said.append("the frame's checksum does not follow from what is before it now, which was written over since, or is "
                        "damaged")
        parts.left.append(LeftFrame(skipped + n, number, page, restarts, ended, said))
    parts.left.reverse()
    if wal[at:].strip(b"\0"):
        parts.unread = (f"its -wal was only partly read: {len(found)} frame(s), and not the {len(wal) - at} bytes after them, "
                        + ("past this reader's limit" if len(found) >= MAX_PAGES else
                           "less than a whole frame" if len(wal) - at < step else
                           "which do not carry the marks SQLite gives an earlier run of the log"))
    return parts


def _filled_ends(pages) -> int:
    """On how many of the pages the bytes that the header says are kept at their ends are not zeros."""
    kept = KEPT.get().size
    return sum(1 for page in pages if page[-kept:].strip(b"\0")) if kept else 0


def _holds_nothing(page: bytes) -> bool:
    """Whether a page is shown to hold nothing: zeros only, or a b-tree's leaf as SQLite makes one, with no cell and
    not a byte left behind. (A page of another kind, or the first one, can say something this reader does not give.)"""
    if not page.strip(b"\0"):
        return True
    begins = struct.unpack(">H", page[5:7])[0] or 65536         # its cells' area: the page's end, less up to 255 bytes
    return page[0] in (0x0A, 0x0D) and len(page) - 255 <= begins <= len(page) and not (page[1:5] + page[7:]).strip(b"\0")


def _holds_cells(page: bytes) -> bool:
    """Whether a page is a b-tree's leaf with a cell in use (page 1 aside, whose b-tree begins after its header)."""
    return len(page) >= 12 and page[0] in (0x0A, 0x0D) and page[3:5] != b"\0\0"


def _map_pages(pages: dict) -> set:
    """The pointer-map pages of a database that vacuums itself (page 1, offset 52, not 0), which belong to no table:
    page 2, and one after each run of the pages it describes. Only those that hold what SQLite writes there."""
    first = pages[1]
    if len(first) < 100 or not struct.unpack_from(">I", first, 52)[0]:
        return set()
    each = (len(first) - first[20]) // 5
    return {n for n in range(2, max(pages) + 1, each + 1) if n in pages
            and all(kind <= 5 for kind in pages[n][:each * 5:5])}


def why_no_records(data: bytes | None, wal: bytes | None, size: int | None = None) -> tuple[str, str]:
    """Why read() gave no record of a database, one of two facts that are not the same in a report: ("empty", ...) where
    its schema and every b-tree were reached and hold no cell, and nothing else in the file or its -wal was passed by;
    else ("not read", ...), with what stopped it. Every field looked at is the evidence's to edit, so whatever does not
    add up is "not read". `size`: the file's, as its directory entry has it."""
    if data is not None and size and len(data) < size:
        return "not read", (f"{len(data)} of the file's {size} bytes could be read" if data else
                            f"none of the file's {size} bytes could be read")
    parts = wal_parts(wal, _page_size(data))
    token = _keeping(data, parts)
    try:
        return _why_none(data, parts)
    finally:
        KEPT.reset(token)


def _why_none(data: bytes | None, parts: WalParts) -> tuple[str, str]:
    logged = parts.unread
    pages = dict(database_pages(data)) if data else {}
    whole = len(pages) * len(pages[1]) if pages else 0
    older: set = set()                  # pages with an earlier copy, in the file or the -wal, that holds cells
    for _, number, page in parts.frames:
        if _holds_cells(pages.get(number, b"")):
            older.add(number)
        pages[number] = page
    # apart from `older`, whose pages the list of tables clears: no record is given here, so none of these gave one
    kept = sum(1 for one in parts.left if not _holds_nothing(one.page))
    if not pages:
        if parts.left:
            return "not read", (f"{len(parts.left)} frame(s) of its -wal are of the database as it was before, and no record in "
                                f"them could be read" + (f"; {logged}" if logged else ""))
        if not data:
            return ("not read", logged) if logged else ("empty", "the file holds 0 bytes")
        also = f"; {logged}" if logged else ""
        if not data.startswith(HEADER):
            return "not read", (f"it does not begin with SQLite's header (its first bytes are {data[:16].hex()}): another kind "
                                f"of file, an encrypted database, or one written over{also}")
        return "not read", f"it is cut short in its header, or the page size there is not one SQLite uses{also}"
    if 1 not in pages:
        return "not read", "its first page, where the list of its tables begins, is neither in the file nor in the -wal"
    older.discard(1)
    steps, left = [MAX_TREE_STEPS], [MAX_SCHEMA_BYTES]
    seen: set = set()                   # over every tree: SQLite gives no page to two, nor to one twice

    def cells(root: int) -> tuple[int, int]:
        """(cells in use, pages missing, not a b-tree's, or reached before) of the b-tree at `root`."""
        held, lost, stack = 0, 0, [root]
        while stack:
            number = stack.pop()
            steps[0] -= 1
            if steps[0] <= 0:
                break
            page, base = pages.get(number, b""), 100 if number == 1 else 0
            if number in seen or len(page) < base + 12 or page[base] not in (0x02, 0x05, 0x0A, 0x0D):
                lost += 1
                continue
            seen.add(number)
            count = struct.unpack_from(">H", page, base + 3)[0]
            if page[base] != 0x05:
                held += count
            if page[base] in (0x02, 0x05):
                children = {struct.unpack_from(">I", page, base + 8)[0]}
                named = min(count, (len(page) - base - 12) // 2)
                for k in range(named):
                    pointer = struct.unpack_from(">H", page, base + 12 + 2 * k)[0]
                    children.add(struct.unpack_from(">I", page, pointer)[0] if pointer + 4 <= len(page) else 0)
                steps[0] -= named + 1
                fresh = children - seen
                lost += count + 1 - len(fresh)          # a child named twice, or already another's
                stack += fresh
        return held, lost

    spent = "its pages point to more pages than this reader follows"
    listed, lost = cells(1)
    listing = set(seen)
    older -= listing                    # the list's own pages: what it held before is no table's record
    if steps[0] <= 0:
        return "not read", spent
    token = TEXT_ENCODING.set(text_encoding(pages[1]) or "utf-8")
    try:
        schema = [values for number in sorted(_leaves(pages, [1], None, steps))
                  for values in _schema_rows(pages, number, steps, left)]
    finally:
        TEXT_ENCODING.reset(token)
    if steps[0] <= 0 or left[0] <= 0:
        return "not read", spent
    if lost or len(schema) < listed:
        return "not read", (f"the list of its tables could not be read whole: {len(schema)} of its {listed} record(s) read, "
                            f"{lost} page(s) missing or damaged")
    # every b-tree listed, an index's too and whatever its type is written as: one that holds a cell is not empty
    trees, tables, unrooted = [], 0, 0
    for values in schema:
        root = values.get("rootpage")
        rooted = isinstance(root, int) and root > 0
        if rooted:
            trees.append(root)
            tables += values.get("type") == "table"
        elif values.get("type") not in ("view", "trigger") and not re.match(
                r"(?i)\s*CREATE\s+VIRTUAL\s+TABLE\b", str(values.get("sql") or "")[:200]):
            unrooted += 1
    held = lost = 0
    for root in trees:
        more, missing = cells(root)
        held, lost = held + more, lost + missing
        if steps[0] <= 0:
            return "not read", spent
    why = []
    if held or lost:
        why.append(f"its {tables} table(s) hold {held} cell(s) in use, none of which this reader could read"
                   + (f", and {lost} page(s) of them are missing or damaged" if lost else ""))
    if unrooted:
        why.append(f"{unrooted} record(s) in the list of its tables name no page where the table begins")
    free = _free_pages(pages, steps)
    if steps[0] <= 0:
        return "not read", spent
    # A page of no tree, not free, with bytes in it: a table taken off the list by an edit, or a value's further pages
    maps = _map_pages(pages)
    strays = sum(1 for number, page in pages.items() if number not in seen and number not in free and number not in maps
                 and page.strip(b"\0") and not (page[0] in (0x0A, 0x0D) and page[3:5] == b"\0\0"))
    if strays:
        why.append(f"{strays} page(s) belong to no table")
    if older:
        why.append(f"{len(older)} page(s) had an earlier copy with cells in it, none of which this reader could read")
    if kept:
        why.append(f"{kept} frame(s) of its -wal, left from before or never committed, hold bytes that this reader read no "
                   f"record from")
    ends = _filled_ends(pages.values())
    if ends:
        why.append(f"the bytes that its header says are kept at pages' ends are not zeros on {ends} page(s), and no record was "
                   f"read from them")
    if data and data.startswith(HEADER) and data[whole:].strip(b"\0"):
        why.append(f"{len(data) - whole} bytes after its last page read")
    if logged:
        why.append(logged)
    if why:
        return "not read", "; ".join(why)
    residue = 0                         # what deleting left behind, on pages with nothing in use: said, not passed by
    for number, page in pages.items():
        if number in free:
            residue += bool(page.strip(b"\0"))
        elif number not in maps and number not in listing:
            residue += bool(page[8:].strip(b"\0"))
    return "empty", ((f"its {tables} table(s) hold no record" if schema else "it has no table")
                     + ", and no deleted one was found"
                     + (f" ({residue} free or emptied page(s) hold bytes left there, not read as a record)" if residue else ""))


def _why_no_tables(data: bytes | None, versions: list, name: str) -> str:
    """Why no table was found, from what is there (the MCP server's round r1110b, item 3: a 28 KB FileZilla
    queue.sqlite3 gave "tables none found" and nothing else, so an empty database and one not parsed read alike)."""
    if not data:
        return f"{name}: no table found: the file is empty, or its contents are not on the volume"
    said = [f"{len(data)} bytes"]
    if data.startswith(HEADER) and len(data) >= 100:
        size = struct.unpack(">H", data[16:18])[0]
        size = 65536 if size == 1 else size
        counted = struct.unpack(">I", data[28:32])[0]
        said.append(f"page size {size}, {counted} page(s) by its header, {len(data) // size if size else 0} in "
                    f"the file")
    pages = [page for _, _, page in versions]
    zeros = sum(1 for page in pages if not page.strip(b"\0"))
    if pages:
        said.append(f"{zeros} of {len(pages)} page(s) all zeros")
    kinds: Counter = Counter()
    texts = []
    budget = [MAX_SCHEMA_BYTES]
    for _, number, page in versions:
        for values, _, _, _, _, _ in page_records(page, number, [MASTER], header_offset=100 if number == 1 else 0,
                                                  budget=budget):
            # the type is the evidence's: cut, and only a few distinct ones kept (the adversarial review of
            # 2026-11-12: 5,000 records with a 905-character type made a note of 4.5 MB)
            kind = str(values.get("type") or "?")[:24]
            kind += " (SQLite's own)" if str(values.get("name") or "").startswith("sqlite_") else ""
            if kind in kinds or len(kinds) < 12:
                kinds[kind] += 1
            else:
                kinds["(other types)"] += 1
            sql = str(values.get("sql") or "")
            if kind == "table" and sql and parse_create(sql) is None and len(texts) < 2:
                texts.append(sql[:120])
    said.append("schema records: " + (", ".join(f"{n} {k}" for k, n in sorted(kinds.items())) or "none"))
    if texts:
        said.append("CREATE TABLE statements not read here (WITHOUT ROWID, or a form this reader does not parse): "
                    + "; ".join(repr(t) for t in texts))
    elif not kinds:
        said.append("no schema at all: a database with no table made yet, or one written over")
    return f"{name}: no table found: " + "; ".join(said)


def _page_size(data: bytes | None) -> int | None:
    """The page size a database's header gives, if there is one."""
    if not data or not data.startswith(HEADER) or len(data) < 18:
        return None
    size, = struct.unpack(">H", data[16:18])
    return 65536 if size == 1 else size


def database_pages(data: bytes):
    """(page number, page) of a database file's pages."""
    if not data.startswith(HEADER) or len(data) < 100:
        return
    size = struct.unpack(">H", data[16:18])[0]
    size = 65536 if size == 1 else size
    if size < 512 or size & (size - 1):
        return
    for number in range(1, min(len(data) // size, MAX_PAGES) + 1):
        yield number, data[(number - 1) * size:number * size]


def _claimed(data: bytes | None, parts: WalParts) -> int:
    """The bytes at the end of every page that the database's header says are kept for an extension (byte 20 of page 1,
    the newest there is; Apple's SQLite sets 12)."""
    firsts = [page for _, number, page in reversed(parts.frames) if number == 1][:1] + [data or b""] + [
        one.page for one in parts.left if one.number == 1]
    return next((first[20] for first in firsts if len(first) >= 100 and first.startswith(HEADER)), 0)


def _keeping(data: bytes | None, parts: WalParts):
    """KEPT for this database, as a token to reset it with."""
    size = next((len(page) for _, page in database_pages(data)), 0) if data else 0
    return KEPT.set(Kept(_claimed(data, parts), data or b"", size, len(data) // size if size else 0,
                         {number: page for _, number, page in parts.frames}))


def _sqlites_own(table: Table) -> bool:
    """Whether a table is one SQLite keeps for itself, by its name and its columns. Its rows in use are given as any
    table's; it is only not looked for in free space, as two columns of any type fit most bytes. A name alone is the
    evidence's to forge (the commit security reviews of 2e97980d and 245a6e8b)."""
    return INTERNAL.get(table.name) == [c.lower() for c in table.columns]


def _without_rowid(sql: str) -> bool:
    """Whether a CREATE TABLE statement ends in WITHOUT ROWID."""
    shape = _sql_shape((sql or "")[:MAX_SQL])[1]
    return bool(re.search(r"(?i)\bWITHOUT\s+ROWID\b", shape[shape.rfind(")") + 1:]))


def _create_texts(page: bytes, budget: list):
    """CREATE TABLE statements anywhere in a page's bytes, to its balanced closing parenthesis: the schema of a table
    whose sqlite_master record lost its header (a deleted record's first bytes, written over). The search goes on
    after each statement (or where its scan stopped), so no byte is scanned twice; `budget` ([bytes left]) bounds
    the scanning across pages. A UTF-16 database's page is read as UTF-8 first, at both byte alignments (a record's
    text can start at an odd offset)."""
    encoding = TEXT_ENCODING.get()
    if encoding != "utf-8":
        for skip in (0, 1):
            yield from _create_texts_utf8(page[skip:].decode(encoding, "replace").encode("utf-8"), budget)
        return
    yield from _create_texts_utf8(page, budget)


def _create_texts_utf8(page: bytes, budget: list):
    start = page.find(b"CREATE TABLE ")
    while start >= 0 and budget[0] > 0:
        depth, at = 0, start + len(b"CREATE TABLE ")
        while at < len(page) and at - start < MAX_SQL:
            char = page[at]
            if char == 0x28:
                depth += 1
            elif char == 0x29:
                depth -= 1
                if depth == 0:
                    # WITHOUT ROWID after it kept: cut off, such a table read as one this reader reads
                    option = re.match(rb"(?i)[\s,]{0,8}(?:STRICT[\s,]{1,8})?WITHOUT\s{1,8}ROWID", page[at + 1:at + 64])
                    try:
                        yield page[start:at + 1 + (option.end() if option else 0)].decode("utf-8")
                    except UnicodeDecodeError:
                        pass
                    break
            elif char < 0x20 and char not in (9, 10, 13):
                break
            at += 1
        budget[0] -= at - start + 1
        start = page.find(b"CREATE TABLE ", at + 1)


def _leaves(pages: dict, roots, seen: set | None = None, steps: list | None = None, called: str | None = None,
            trees: dict | None = None, again: set | None = None, misfits: set | None = None) -> set:
    """The table-leaf pages b-trees reach from `roots` through their interior pages (0x05), in `pages` (number ->
    page); a page missing from them ends that branch. One walk for every root: a page is entered once (`seen`, kept
    across calls), and MAX_TREE_STEPS pointers are followed in all (`steps`, [left]). For the b-tree of the table `called`:
    `trees` gets each page entered -> its name, `again` those a tree entered before has too, and `misfits` those that by
    their first byte are no table's."""
    seen = set() if seen is None else seen
    trees, again, misfits = ({} if trees is None else trees), (set() if again is None else again), (set() if misfits is None else misfits)
    again.update(r for r in roots if r in seen)
    steps = [MAX_TREE_STEPS] if steps is None else steps
    found, stack = set(), [r for r in roots if r not in seen]
    while stack and steps[0] > 0:
        steps[0] -= 1
        number = stack.pop()
        if number in seen or number not in pages:
            continue
        page, base = pages[number], 100 if number == 1 else 0
        if len(page) < base + 12:
            continue
        if page[base] not in (0x05, 0x0D):              # not entered: it may be an index's, whose b-tree is walked too
            misfits.add(number)
            continue
        seen.add(number)
        trees[number] = called
        if page[base] == 0x0D:
            found.add(number)
        elif page[base] == 0x05:
            cells = struct.unpack_from(">H", page, base + 3)[0]
            children = [struct.unpack_from(">I", page, base + 8)[0]]
            for k in range(min(cells, (len(page) - base - 12) // 2, max(steps[0], 0))):
                pointer = struct.unpack_from(">H", page, base + 12 + 2 * k)[0]
                if pointer + 4 <= len(page):
                    children.append(struct.unpack_from(">I", page, pointer)[0])
            steps[0] -= len(children)
            again.update(child for child in children if child in seen)
            stack += [child for child in children if child not in seen]
    return found


def read(data: bytes | None, wal: bytes | None, name: str, notes: list) -> tuple[list[Table], list[Record]]:
    """The tables and the records of a database (its file's bytes, or None when it is gone) and its -wal, its text read
    in the encoding its header names; where that names none (a new database, its first transactions in the -wal only),
    the one page 1 in the -wal names. SQLite never changes it: where the two differ, one is stale or forged, and the one
    the CREATE TABLE statements are written in is used, and said (UTF-8 where no header is left: said so when that is a
    guess)."""
    parts = wal_parts(wal, _page_size(data))
    kept = _keeping(data, parts)
    try:
        return _read_as(data, parts, wal, name, notes)
    finally:
        KEPT.reset(kept)


def _read_as(data: bytes | None, parts: WalParts, wal: bytes | None, name: str, notes: list) -> tuple[list[Table], list[Record]]:
    """read(), with what the header keeps at pages' ends known."""
    encoding = text_encoding(data)
    in_log = {text_encoding(page) for _, number, page in parts.frames if number == 1} - {None}
    if encoding is None and not in_log:
        in_log = {text_encoding(one.page) for one in parts.left if one.number == 1} - {None}
    if encoding is None and len(in_log) == 1:
        encoding, = in_log
    elif in_log - {encoding}:
        named = ([encoding] if encoding else []) + sorted(in_log - {encoding})
        fits = {e: _schema_fits(data, parts, e) for e in named}
        used = max(named, key=fits.get)
        notes.append(f"{name}: its header names {encoding or 'no'} text encoding, and its -wal's page 1 names another text "
                     f"encoding ({', '.join(sorted(in_log))}), which SQLite does not write: read as {used}, "
                     + (f"in which its schema reads ({fits[used]} record(s))"
                        if list(fits.values()).count(fits[used]) == 1 else "a guess: its schema reads no better in one"))
        encoding = used
    token = TEXT_ENCODING.set(encoding or "utf-8")
    try:
        found = _read(data, parts, name, notes)
    finally:
        TEXT_ENCODING.reset(token)
    if encoding is None and data and data.startswith(HEADER):
        notes.append(f"{name}: its header names no text encoding SQLite writes: its text read as UTF-8")
    elif encoding is None and wal:
        notes.append(f"{name}: no database header to name its text encoding: the -wal's text read as UTF-8")
    elif encoding not in (None, "utf-8"):
        notes.append(f"{name}: its text is {encoding.upper().replace('-LE', 'LE').replace('-BE', 'BE')}, "
                     f"as its header says")
    if parts.unread:
        notes.append(f"{name}: {parts.unread}")
    return found


def _schema_fits(data: bytes | None, parts: WalParts, encoding: str) -> int:
    """How many of sqlite_master's records in use, on the pages its b-tree reaches, read as a schema's in `encoding`. (A
    search for "CREATE TABLE" cannot tell: each UTF-16 byte order's bytes hold the other's.)"""
    pages = dict(database_pages(data)) if data and data.startswith(HEADER) else {}
    pages.update((number, page) for _, number, page in parts.frames)
    token, left = TEXT_ENCODING.set(encoding), [MAX_SCHEMA_BYTES >> 2]
    try:
        return sum(values.get("type") in ("table", "index", "view", "trigger") and isinstance(values.get("rootpage"), int)
                   and str(values.get("sql") or "").startswith("CREATE ")
                   for number in sorted(_leaves(pages, [1])) for values in _schema_rows(pages, number, [MAX_TREE_STEPS], left))
    finally:
        TEXT_ENCODING.reset(token)


def _read(data: bytes | None, parts: WalParts, name: str, notes: list) -> tuple[list[Table], list[Record]]:
    # (where, page number, page), oldest first: what a -wal keeps from before, the file, and the -wal's frames in effect
    left = sorted(parts.left, key=lambda one: (one.restarts > 0, -one.restarts, one.frame))
    versions = [(f"frame {one.frame} of {name}-wal (page {one.number})", one.number, one.page) for one in left]
    if left:
        since = Counter(one.restarts for one in left)
        notes.append(f"{name}-wal: {len(left)} frame(s) that are not of the database now, read as older, never as live: "
                     + "; ".join(f"{since[k]} from " + (f"before it was last started again ({k} time(s) since)" if k else
                                                        "since then that SQLite does not use (not committed, or after a "
                                                        "checksum that does not hold)")
                                 for k in list(sorted(since))[:10]) + (" and more" if len(since) > 10 else ""))
    if data and data.startswith(HEADER):
        versions += [(f"page {n} of {name}", n, page) for n, page in database_pages(data)]
    elif data:
        notes.append(f"{name} does not begin with SQLite's header (written over?): only its -wal is read")
    versions += [(f"frame {f} of {name}-wal (page {n})", n, page) for f, n, page in parts.frames]
    if parts.unread and not parts.frames and not left:
        notes.append(f"{name}-wal holds no frames this reader can use")
    newest = {}                         # of the database now: a page only an earlier run of the -wal holds has none
    for i in range(len(left), len(versions)):
        newest[versions[i][1]] = i
    # The schema: every sqlite_master record in every page and frame, live or carved, the newest first. Page 1 is
    # its root; a schema too large for one page continues on other leaf pages.
    tables: dict[str, Table] = {}
    unread: dict[str, str] = {}             # a table with rows here that this reader does not read -> why
    gone: dict[str, Table] = {}             # WITHOUT ROWID tables of any schema here; in the end, those dropped since
    gone_names = bounded.Distinct(MAX_GONE)
    own_pages: set[str] = set()             # tables taken for SQLite's own (INTERNAL's names at most): not carved for
    schema_budget = [MAX_SCHEMA_BYTES]
    parsing, live_parsing, known = [MAX_SCHEMA_BYTES], [MAX_SCHEMA_BYTES], {}

    def parse(sql: str, budget: list, without_rowid: bool = False) -> Table | None:
        """parse_create, once for each text, within a budget: a crafted page can hold one text many times over. The
        tables in use now have a budget of their own (`live_parsing`), which nothing in free space or an old page can
        spend; a text not parsed because a budget ran out is not remembered as one that does not parse."""
        if (sql, without_rowid) not in known:
            budget[0] -= min(len(sql), MAX_SQL) + 64
            if budget[0] <= 0:
                return None
            known[sql, without_rowid] = parse_create(sql, True) if without_rowid else parse_create(sql)
        return known[sql, without_rowid]
    def without(sql: str) -> bool:
        """_without_rowid, as `parse` is: once for each text, within the budget of the tables in use."""
        if (sql, None) not in known:
            live_parsing[0] -= min(len(sql), MAX_SQL) + 64
            if live_parsing[0] <= 0:
                return False
            known[sql, None] = _without_rowid(sql)
        return known[sql, None]

    def dropped(called: str, sql: str) -> bool:
        """Whether a statement is a WITHOUT ROWID table's this reader reads: kept in `gone`, the newest of a name."""
        kept = parse(sql, parsing, True) if _without_rowid(sql) else None
        if kept is not None and gone_names.add(called):
            gone.setdefault(called, kept)
        return kept is not None and called in gone
    for i in range(len(versions) - 1, -1, -1):
        number, page = versions[i][1], versions[i][2]
        for values, _, _, _, _, _ in page_records(page, number, [MASTER], header_offset=100 if number == 1 else 0,
                                                  budget=schema_budget):
            if values.get("type") == "table" and values.get("name") and values["name"] not in tables \
                    and str(values.get("sql") or "").upper().startswith("CREATE TABLE"):
                parsed = parse(values.get("sql") or "", parsing)
                if parsed and _sqlites_own(parsed):
                    own_pages.add(parsed.name)              # here too: the search of the texts, below, takes fewer forms
                    continue
                if parsed and parsed.name not in tables:
                    tables[parsed.name] = parsed
                elif parsed is None and dropped(values["name"], values["sql"]):
                    continue                                    # one still in use is taken from `gone`, below
                elif parsed is None and len(unread) < MAX_UNREAD_NAMES and parsing[0] > 0:
                    unread.setdefault(values["name"], WITHOUT_ROWID if _without_rowid(values["sql"]) else
                                      "its CREATE TABLE is in a form this reader does not parse")
            elif values.get("type") == "table" and len(unread) < MAX_UNREAD_NAMES and re.match(
                    r"(?i)\s*CREATE\s+VIRTUAL\s+TABLE\b", str(values.get("sql") or "")[:200]) and values.get("name"):
                unread.setdefault(values["name"], "a virtual table: what it keeps here is in the tables named after it")
    for i in range(len(versions) - 1, -1, -1):          # a table whose schema record lost its header: its text
        for text in _create_texts(versions[i][2], schema_budget):
            parsed = parse(text, parsing)
            if parsed and _sqlites_own(parsed):
                own_pages.add(parsed.name)
            if parsed and parsed.name not in tables and not _sqlites_own(parsed):
                tables[parsed.name] = parsed
            elif parsed is None and (name_in := re.match(rf"(?is)\s*CREATE\s+TABLE\s+({NAME})", text)):
                dropped(_unquoted(name_in[1]), text)
    # Which pages are live: the leaves reached from page 1 (sqlite_master) and each table's root page, in the newest
    # copy of every page. A newest page no b-tree reaches (on the freelist, or a dropped table's) holds deleted rows.
    current = {versions[i][1]: versions[i][2] for i in newest.values()}
    walked, steps = set(), [MAX_TREE_STEPS]
    trees, again, misfits = {}, set(), set()
    shared = bounded.Capped(MAX_UNREAD_NAMES)                              # tables in use whose root another's b-tree has
    reached = _leaves(current, [1], walked, steps, "sqlite_master", trees, again, misfits) if 1 in current else set()
    schema_leaves = frozenset(reached)
    kept = KEPT.get().size
    if kept:
        ends = _filled_ends(current.values())
        notes.append(f"{name}: its header says that the last {kept} byte(s) of every page are kept for an extension: they are read as "
                     f"the rest of a page, and a row that lies in them says so; "
                     + (f"on {ends} page(s) in use they are not zeros" if ends else "they are zeros on every page in use"))
    late = bounded.Capped(MAX_UNREAD_NAMES)                                # tables in use whose schema the budget did not reach
    differing = bounded.Capped(MAX_UNREAD_NAMES)

    def named_as(table: Table, called: str) -> Table:
        """A table in use under the name SQLite calls it, sqlite_master's, and its statement's told where it differs
        (never in what SQLite writes)."""
        if not called or called == table.name:
            return table
        differing.add(f"{called[:80]!r} is {table.name[:80]!r} in its CREATE TABLE")
        return replace(table, name=called)
    live_schema = [MAX_SCHEMA_BYTES]
    internal: dict[str, Table] = {}                     # SQLite's own, in use: read, not carved for
    indexed: dict[str, Table] = {}                      # the WITHOUT ROWID tables in use, by name
    index_owners: dict[int, Table] = {}                 # a page in one's b-tree -> the table
    index_roots: list[int] = []                         # of every index and WITHOUT ROWID table in use
    owners: dict[int, tuple] = {}                       # a page in a table's b-tree -> (its name, the Table or None)
    for number in sorted(reached):                      # sqlite_master's live leaves: their records' only, no carving
        for values in _schema_rows(current, number, steps, live_schema):
            if isinstance(values.get("rootpage"), int) and (values.get("type") == "index" or values.get("type") == "table"
                                                            and without(str(values.get("sql") or ""))):
                index_roots.append(values["rootpage"])
            if isinstance(values.get("rootpage"), int) and values.get("type") == "table" and values["rootpage"] in walked:
                again.add(values["rootpage"])
                shared.add(str(values.get("name") or "")[:80])
            elif isinstance(values.get("rootpage"), int) and values.get("type") == "table":
                sql = str(values.get("sql") or "")
                if without(sql):
                    table = parse(sql, live_parsing, True)
                    if table is None and live_parsing[0] <= 0:
                        late.add(str(values.get("name") or "")[:80])
                    if table is not None:
                        table = named_as(table, str(values.get("name") or ""))
                        indexed[table.name] = table
                        for leaf in _index_pages(current, values["rootpage"], walked, steps):
                            index_owners[leaf] = table
                    continue
                own = parse(sql, live_parsing)
                if own is None and live_parsing[0] <= 0:
                    late.add(str(values.get("name") or "")[:80])
                name_of = str(values.get("name") or "")
                if own is not None:
                    own = named_as(own, name_of)
                if own is not None and _sqlites_own(own):
                    internal[own.name] = own
                    own_pages.add(own.name)
                elif own is not None:
                    tables[own.name] = own              # as it is now, not as an earlier or carved schema had it
                leaves = _leaves(current, [values["rootpage"]], walked, steps, name_of, trees, again, misfits)
                for leaf in leaves:
                    owners.setdefault(leaf, (name_of, own))
                reached |= leaves
    reached |= set(index_owners)
    contested = {trees[number] for number in again if number in trees}
    if again:
        notes.append(f"{name}: {len(again)} page(s) are in the b-trees of more than one table, which SQLite does not write"
                     + (f" (the root page of {shared.said(show=repr)} is in another's)" if shared else "")
                     + ": their rows are given as those of the one listed first that they fit, and may be another's")
    misfits = {number for number in misfits if number not in index_owners and current[number][0] in (0x02, 0x0A)} | {
        number for number, page in current.items() if _mislabelled(page, 100 if number == 1 else 0, current)}
    if misfits:
        notes.append(f"{name}: {len(misfits)} page(s) are by their first byte none that holds a table's rows, but are in a table's "
                     f"b-tree or have rows in them (page(s) {', '.join(map(str, sorted(misfits)[:20]))}"
                     f"{' and more' if len(misfits) > 20 else ''}): searched as free space is, so that rows in use there are "
                     f"given as deleted")
    for table in indexed:
        unread.pop(table, None)
        gone.pop(table, None)
    # Pages nothing uses now, for the rows of WITHOUT ROWID tables: known only when every index in use was walked
    # (both kinds have their part of the tables looked for: many of one do not keep the other out)
    share = max(MAX_TABLES // 2, MAX_TABLES - len(indexed))
    lost = list(gone.values())[:share]
    keyed, index_steps, indexes = [*list(indexed.values())[:MAX_TABLES - len(lost)], *lost], [MAX_TREE_STEPS], set()
    beyond = len(indexed) + len(gone) - len(keyed) + gone_names.dropped
    if keyed:
        for root in index_roots:
            _index_pages(current, root, indexes, index_steps)
    free_steps = [MAX_TREE_STEPS]           # its own: a long list of free pages is no reason not to look for rows
    free_pages = _free_pages(current, free_steps) if keyed else set()
    if free_steps[0] <= 0:
        notes.append(f"{name}: SQLite's list of free pages is too long: not read whole")
    loose = bool(keyed) and 1 in current and min(index_steps[0], steps[0], live_schema[0], live_parsing[0]) > 0
    if keyed and not loose:
        notes.append(f"{name}: which pages are in use is not known here: deleted rows of WITHOUT ROWID tables are looked for "
                     f"on those tables' own pages only")
    if loose and beyond:
        notes.append(f"{name}: {beyond} more WITHOUT ROWID table(s), in use or dropped: on pages no table has now, rows of "
                     f"{len(keyed)} are looked for")
    if gone:
        notes.append(f"{name}: WITHOUT ROWID tables dropped since, their rows "
                     + ("looked for on pages no table or index has now: " if loose else "not looked for: ")
                     + ", ".join(repr(t.name[:80]) for t in lost[:MAX_UNREAD_NAMES])
                     + (" and more" if len(lost) > MAX_UNREAD_NAMES else ""))
    # An earlier table of the same name that had rowids, from an older or carved schema: its deleted rows are looked
    # for as any table's, and said to be its own (the commit security review of f371a424: they were left out)
    earlier = {t.name for t in tables.values() if t.name in indexed}
    for reason in dict.fromkeys(unread.values()):       # one whose text was read after all is in `tables`
        names = [n for n, why in unread.items() if why == reason and (n not in tables or why == WITHOUT_ROWID)]
        if names:
            notes.append(f"{name}: not read (that no row of it is here does not mean it is empty): "
                         + ", ".join(repr(n[:80]) for n in names) + f": {reason}")
    if indexed:
        notes.append(f"{name}: a deleted row of a WITHOUT ROWID table may be missed, as SQLite writes over its first types: "
                     + ", ".join(repr(n[:80]) for n in list(indexed)[:MAX_UNREAD_NAMES])
                     + (" and more" if len(indexed) > MAX_UNREAD_NAMES else ""))
    if schema_budget[0] <= 0 or steps[0] <= 0 or parsing[0] <= 0 or live_schema[0] <= 0:
        notes.append(f"{name}: the schema search or the b-tree walk reached its limit; some tables or live pages "
                     f"may be missed")
    if own_pages:
        notes.append(f"{name}: deleted rows of {', '.join(sorted(own_pages))}, by name and columns SQLite's own, are looked "
                     f"for on pages in use of the table only")
    if differing:
        notes.append(f"{name}: a table's name differs from its statement's, which SQLite does not write: "
                     f"{differing.said('; ')}")
    if late:
        notes.append(f"{name}: too much schema text: not read, though in use: {late.said(show=repr)}")
    if not tables and not indexed and not internal and not gone:
        notes.append(_why_no_tables(data, versions, name))
    ordered = sorted(tables.values(), key=lambda t: -len(t.columns))    # the most columns first: fewer false matches
    if len(ordered) > MAX_TABLES:
        notes.append(f"{len(ordered)} tables: in pages no table owns now, rows of the {MAX_TABLES} with the most columns "
                     f"are looked for")
        ordered = ordered[:MAX_TABLES]
    alike: dict = {}                    # tables whose rows look the same: which one a stray row is of is a guess
    for table in ordered:
        alike.setdefault((tuple(table.kinds), table.alias), []).append(table.name)
    budget, tries, older = [MAX_CARVED], [MAX_HEADER_TRIES], [MAX_OLDER_DECODES]
    passed_by: list = []
    records: list[Record] = []
    seen, cells, missed = {}, MAX_VALUES, [0]
    # A row is told by its table, values and rowid: two rows alike but for the rowid are two. One with no rowid known
    # (its header partly written over) may be any that has those values
    alike_values: dict = {}             # a row's table and values -> the key it is in `seen` under
    unread_rows: dict = {}              # a table -> [its rows in use that could not be read, the first rowids]
    follow_left = [MAX_FOLLOWED]
    follow = _follower(current, follow_left)
    index_budget, index_tries, partly, cut_short = [MAX_CARVED], [MAX_HEADER_TRIES], [], []
    every = [*tables.values(), *indexed.values(), *gone.values(), *internal.values()]

    too_many = f"more than {MAX_RECORDS} records, or {MAX_VALUES} values: the rest are not read"

    def full() -> bool:
        return len(records) >= MAX_RECORDS or cells < 0

    def key_of(table: Table, values: dict) -> tuple:
        return table.name, table.declared is None, tuple(sorted((k, repr(v)) for k, v in values.items()))
    # what is of the database now first: what is left from before takes no part of its limits, nor its rows' places. Of
    # that, what was committed first: a row in both is told as the committed one's
    def guessed(number: int) -> str | None:
        """Why a cell in use on this page may be the row of another table than the one whose b-tree has it."""
        if number in schema_leaves:
            return SCHEMAS_PAGE
        whose, own = owners.get(number) or (None, None)
        if whose is None or own is not None and whose not in contested:
            return None
        return (f"it lies on a page of {whose[:80]!r}, " + ("which is in the b-tree of another table too" if whose in contested else
                                                            "whose statement is not read here") + ": which table it is of is a guess")
    for i in (*range(len(left), len(versions)), *sorted(range(len(left)), key=lambda i: not left[i].committed)):
        where, number, page = versions[i]
        before = left[i].said if i < len(left) else []
        found = page_records(page, number, ordered, header_offset=100 if number == 1 else 0, budget=budget, tries=tries,
                             passed_by=passed_by, schema_page=number in schema_leaves, owner=owners.get(number),
                             current=newest.get(number) == i, older=older, follow=follow,
                             unread=unread_rows, guess=guessed(number), misfit=number in misfits if newest.get(number) == i else
                             _mislabelled(page, 100 if number == 1 else 0, current))
        if number in index_owners:
            mine, short = [], []
            partly.append((where, before, mine))
            cut_short.append((where, before, short))
            found = itertools.chain(found, index_records(page, index_owners[number], newest.get(number) == i, missed,
                                                         follow),
                                    index_deleted(page, [index_owners[number]], None, index_budget, index_tries, mine, short))
        elif loose and number not in reached and number not in indexes and page[0] not in (0x05, 0x0D):
            short = []
            cut_short.append((where, before, short))
            found = itertools.chain(found, index_deleted(
                page, keyed, "in an earlier copy of a page no table or index here has now, perhaps part of a long value"
                if newest.get(number) != i else "on a page SQLite has as free, perhaps part of a long value deleted since"
                if number in free_pages else
                "on a page no table or index here has, nor SQLite's list of free pages: perhaps part of a long value in use",
                index_budget, index_tries, [], short))
        for values, table, rowid, live, offset, cut in found:
            if kept and offset >= len(page) - kept and _kept_note(kept)[0] not in cut:
                cut = cut + _kept_note(kept)
            twins = [t for t in alike.get((tuple(table.kinds), table.alias), ()) if t != table.name]
            if twins and table.declared is None and (number not in owners or owners[number][1] is not table or newest.get(number) != i):
                cut = cut + [f"its table is told by its columns alone: it may be of "
                             f"{', '.join(repr(t[:80]) for t in twins[:5])}{' or others' if len(twins) > 5 else ''}"]
            if table.declared is None and table.name in earlier:
                cut = cut + ["of an earlier table of this name, which was no WITHOUT ROWID table"]
            if not live or (newest.get(number) == i and number not in reached):
                state = "deleted"               # carved from free space, or a cell of a page no b-tree reaches
            else:
                state = "live" if newest.get(number) == i else "older copy"
            valued = key_of(table, values)
            key = (*valued, rowid)
            known = alike_values.get(valued)
            if key not in seen and known is not None:
                if rowid is None:
                    key = known
                elif known[-1] is None:         # the one with no rowid known: taken for this row, and for no other
                    seen[key] = seen.pop(known)
                    alike_values[valued] = key
            rank = {"live": 0, "older copy": 1, "deleted": 2}[state] + (0 if not before else 3 if left[i].committed else 6)
            cut = cut + before
            if key in seen:
                if rank < seen[key][0]:
                    record = records[seen[key][1]]
                    record.state, record.where, record.offset, seen[key] = state, where, offset, (rank, seen[key][1])
                    record.rowid, record.notes = rowid, cut         # what is said is of the copy now described
                continue
            cells -= len(values)
            if full():
                notes.append(too_many)
                return every, records
            seen[key] = (rank, len(records))
            alike_values.setdefault(valued, key)
            records.append(Record(table.name, values, rowid, state, where, offset, cut))
    # last, as a row found whole anywhere is not given again as one that may be it
    for where, before, offset, table, rows in ((where, before, *one) for where, before, mine in partly for one in mine):
        keys = [key_of(table, row) for row in rows]
        if any(key in alike_values for key in keys) or tuple(keys) in seen:
            continue
        cells -= len(table.columns)
        if full():
            notes.append(too_many)
            break
        values, cut = _told(rows, table.declared)
        cut = cut + before
        seen[tuple(keys)] = (2, len(records))
        records.append(Record(table.name, values, None, "deleted", where, offset, cut))
    pieces = copies = 0
    if any(short for _, _, short in cut_short):
        known: dict = {}                    # [the row, its types once asked for] of each given, by table and key's first
        firsts = {t.name: t.columns[0] for t in keyed}
        for record in records:
            if record.table in firsts and firsts[record.table] in record.values:
                known.setdefault((record.table, repr(record.values[firsts[record.table]])), []).append([record.values, None])
        for where, before, offset, table, values, cut, whole, serials in (
                (where, before, *one) for where, before, short in cut_short for one in short):
            cut = cut + before
            if not whole:
                pieces += 1                 # its key is cut: a piece of a row, and which one is not known
                continue
            like = known.setdefault((table.name, repr(values[whole[0]])), [])
            # every column of every one compared, and the bytes of this one's texts with each
            index_tries[0] -= len(like) * (len(table.columns) + sum(len(v) for v in values.values() if isinstance(v, (str, bytes))) // 64)
            if index_tries[0] <= 0:
                break
            for one in like:
                if one[1] is None:
                    one[1] = [_types_of(one[0].get(c)) for c in table.columns]
            if any(_same_as_known(values, whole, serials, table, *one) for one in like):
                if len(whole) >= table.key:
                    copies += 1
                    continue
                cut = cut + ["what is left of it is as in another row given: it may be a copy of that one"]
            cells -= len(values)
            if full():
                notes.append(too_many)
                break
            like.append([values, [(serial,) for serial in serials]])
            records.append(Record(table.name, values, None, "deleted", where, offset, cut))
    if copies:
        notes.append(f"{name}: {copies} partly overwritten row(s) of WITHOUT ROWID tables not listed: their whole key, and "
                     f"all else that is left of them, is as in a row given")
    if pieces:
        notes.append(f"{name}: {pieces} piece(s) of rows of WITHOUT ROWID tables not listed, as even the key's first value is "
                     f"partly written over; many are copies of rows still in use")
    if unread_rows:
        notes.append(f"{name}: {sum(n for n, _ in unread_rows.values())} row(s) in use could not be read, as they are damaged "
                     f"or their overflow pages are not there: "
                     + "; ".join(f"{t[:80]!r}: {n} (rowid {', '.join(map(str, some))}{' and more' if n > len(some) else ''})"
                                 for t, (n, some) in list(unread_rows.items())[:10])
                     + (" and more" if len(unread_rows) > 10 else ""))
    if follow_left[0] <= 0:
        notes.append(f"{name}: more than {MAX_FOLLOWED} bytes of overflow pages for rows whose column types go on there: the "
                     f"rest not followed")
    if KEPT.get().left[0] <= 0:
        notes.append(f"{name}: how its longest rows are divided was no longer checked after {MAX_TREE_STEPS} overflow pages: taken "
                     f"as its header says")
    if missed[0]:
        notes.append(f"{name}: {missed[0]} row(s) in use of WITHOUT ROWID tables could not be read")
    if passed_by:
        pages = list(dict.fromkeys(n for n, _, _ in passed_by))
        whose = [repr(t[:80]) for t in dict.fromkeys(t for _, _, t in passed_by) if t]
        notes.append(f"{name}: {len(passed_by)} record(s) in use of no table read here "
                     f"{'(' + ', '.join(whose[:10]) + (' and more' if len(whose) > 10 else '') + ') ' if whose else ''}"
                     f"({sum(b for _, b, _ in passed_by)} "
                     f"bytes, on page(s) {', '.join(map(str, pages[:20]))}{' and more' if len(pages) > 20 else ''}): not "
                     f"given, and not searched for deleted rows inside them")
    if tries[0] <= 0:
        notes.append(f"{name}: free space that looks like freed cells over and over: after {MAX_HEADER_TRIES} tries, deleted "
                     f"records whose own header SQLite wrote over were no longer looked for")
    if index_tries[0] <= 0 or index_budget[0] <= 0:
        notes.append(f"{name}: the search for deleted rows of WITHOUT ROWID tables reached its limit; some may be missed")
    if older[0] <= 0:
        notes.append(f"{name}: after {MAX_OLDER_DECODES} tries, rows with fewer values than their table has columns were no "
                     f"longer looked for")
    if budget[0] <= 0:
        notes.append(f"{name}: more than {MAX_CARVED >> 20} MiB of free space; the rest was not searched for deleted "
                     f"records")
    return every, records
