"""Windows Search's index: what the Windows Search service indexed, from its ESE database (Windows.edb, Windows Vista to
10): files and folders, Outlook messages and attachments (mapi15), Internet Explorer history (iehistory), Sticky Notes,
offline files (csc), each with the properties Windows read from it, and the text it indexed. The index keeps items
the volume or the mail store no longer has (a message deleted from Outlook, a file deleted from the disk) until it
is updated.

Windows Vista and 7 keep one record per item in SystemIndex_0A, a column per Windows property
(System_ItemPathDisplay, System_Message_FromAddress, ...; the item's ID in DocID); dissect.database reads the ESE
database and names them. Dates are FILETIMEs stored big-endian there, sizes big-endian 64-bit integers. Windows 10
keeps them in SystemIndex_PropertyStore, its columns named with the property's ID in front ("4447-System_ItemPath
Display", "15F-System_DateModified"; the item's ID in WorkID), dates and sizes little-endian, and its indexed text
plain. Windows 7's indexed text (System_Search_AutoSummary) is scrambled: each byte
XORed with a mask from 0x05000113 XOR the value's length, and with its own index, as libyal's libesedb documents it
(Joachim Metz). Its first byte then says how the rest is kept, as libesedb's esedbtools/windows_search.c reads it: bit 1, XPRESS
Huffman ([MS-XCA] 2.2) after a 16-bit size; then 0, UTF-16 compressed in runs ([count][high byte][count low
bytes] ...); 1, 8-bit text in the system's code page (Windows-1252 here, libesedb's default); 4, narrow text.

A database whose header says it was not shut down cleanly (the service was running) is read as its pages are: changes
only in its transaction logs (MSS*.log) are not applied, and a note says so. Windows 11 keeps the index in a SQLite
database, Windows.db (read_sqlite). read_entry reads either.
"""

from __future__ import annotations

import re
import struct

from . import xpress
from .names import decode_utf16
from .unread import unanswered

MAX_RECORDS = 2_000_000
MAX_TEXT = 1 << 20              # characters of indexed text kept
MAX_COMPRESSED = 16 << 20       # bytes of a value inflated
FILETIME_EPOCH = 116_444_736_000_000_000
TABLES = (("SystemIndex_0A", ">"), ("SystemIndex_PropertyStore", "<"))   # (table, byte order of dates and sizes)
DEFAULT = "/ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.edb"
DEFAULT_SQLITE = "/ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.db"     # Windows 11
# Where Windows keeps one index for each account (Server 2019 and later, and Windows 10 and 11 with many sessions): SID/SID.edb or .db
ACCOUNT = re.compile(r"(?is).*/appdata/roaming/microsoft/search/data/applications/(s-1-[0-9-]+)/\1\.(?:edb|db)")
MAX_ACCOUNTS = 256
SQLITE_MAGIC = b"SQLite format 3\x00"

# The properties listed, by column: (column, output name, kind); kind: text, date, size, list, int, bool
PROPERTIES = [
    ("DocID|WorkID", "doc_id", "int"), ("System_Search_Store", "store", "text"), ("System_ItemPathDisplay", "path", "text"),
    ("System_ItemUrl", "url", "text"), ("System_ItemTypeText", "item_type", "text"),
    ("System_Size", "size", "size"), ("System_DateCreated", "created", "date"),
    ("System_DateModified", "modified", "date"), ("System_DateAccessed", "accessed", "date"),
    ("System_Search_GatherTime", "indexed", "date"), ("System_FileOwner", "owner", "text"),
    ("System_Subject", "subject", "text"), ("System_Message_FromName", "from_name", "list"),
    ("System_Message_FromAddress", "from_address", "list"), ("System_Message_ToName", "to_name", "list"),
    ("System_Message_ToAddress", "to_address", "list"), ("System_Message_CcAddress", "cc_address", "list"),
    ("System_Message_DateSent", "sent", "date"), ("System_Message_DateReceived", "received", "date"),
    ("System_Message_AttachmentNames", "attachments", "list"), ("Microsoft_IE_Title", "ie_title", "text"),
    ("Microsoft_IE_VisitCount", "ie_visit_count", "int"), ("System_IsDeleted", "deleted", "bool"),
]


def scrambled(raw: bytes) -> bytes:
    """Undo Windows Search's XOR of a value (libesedb's "Windows Search encoding")."""
    mask = 0x05000113 ^ len(raw)
    return bytes(c ^ ((mask >> (8 * (i & 3))) & 0xFF) ^ (i & 0xFF) for i, c in enumerate(raw))


def _runs(data: bytes) -> str:
    """UTF-16 kept as runs of [count][high byte][count low bytes]."""
    out, at = bytearray(), 0
    while at + 2 <= len(data) and len(out) < 2 * MAX_TEXT:
        count, high = data[at], data[at + 1]
        for low in data[at + 2:at + 2 + count]:
            out += bytes((low, high))
        at += 2 + count
    return decode_utf16(bytes(out))     # the units joined first: a character past U+FFFF is two of them


def text(raw) -> str | None:
    """The indexed text of a System_Search_AutoSummary value (Windows 10's is a string already)."""
    if isinstance(raw, str):
        return raw[:MAX_TEXT] or None
    if not isinstance(raw, (bytes, bytearray)) or not raw:
        return None
    data = scrambled(bytes(raw[:MAX_COMPRESSED]))
    kind, body = data[0], data[1:]
    if kind & 2:
        if len(body) < 2:
            raise ValueError("a compressed value shorter than its size field")
        size = struct.unpack_from("<H", body)[0]
        body = xpress.decompress(body[2:], size)
    kind &= ~2
    if kind == 0:
        result = _runs(body)
    elif kind == 1:                 # 8-bit text in the system's code page (libesedb's default: Windows-1252)
        result = body[:MAX_TEXT].decode("cp1252", "replace")
    elif kind == 4:                 # uncompressed narrow text, as libesedb exports it
        result = body[:MAX_TEXT].decode("utf-8", "replace")
    else:
        raise ValueError(f"an unknown Windows Search value type {kind:#x}")
    return result.rstrip("\x00")[:MAX_TEXT] or None


def filetime(raw, order: str = ">"):
    if isinstance(raw, (bytes, bytearray)) and len(raw) == 8:
        value = struct.unpack(order + "Q", raw)[0]
    elif isinstance(raw, int):
        value = raw
    else:
        return None
    return (value - FILETIME_EPOCH) * 100 if FILETIME_EPOCH < value < 0x7FFFFFFFFFFFFFFF else None


def _value(raw, kind: str, order: str = ">"):
    if raw is None:
        return None
    if kind == "date":
        return filetime(raw, order)
    if kind == "size":
        return struct.unpack(order + "Q", raw)[0] if isinstance(raw, (bytes, bytearray)) and len(raw) == 8 else \
            raw if isinstance(raw, int) else None
    if kind == "list":
        items = raw if isinstance(raw, list) else [raw]
        return "; ".join(str(v) for v in items if v not in (None, "")) or None
    if kind == "int":
        return int(raw) if isinstance(raw, int) and not isinstance(raw, bool) else None
    if kind == "bool":
        return bool(raw)
    if isinstance(raw, (bytes, bytearray)):
        return bytes(raw).decode("utf-16-le", "replace").rstrip("\x00") or None
    return str(raw)


def database_state(fh) -> int | None:
    """The ESE header's state: 2 dirty (not shut down cleanly), 3 clean."""
    try:
        fh.seek(0)
        head = fh.read(0x40)
        return struct.unpack_from("<I", head, 0x34)[0] if len(head) >= 0x38 and head[4:8] == b"\xef\xcd\xab\x89" \
            else None
    except OSError as exc:
        if unanswered(exc):
            raise
        return None


def read(fh, notes: list, with_text: bool = True):
    """Each item of the index: a dict of PROPERTIES' names, and "text"."""
    from dissect.database.ese import ESE

    state = database_state(fh)
    if state is None:
        raise ValueError("not an ESE database (no 0x89abcdef signature)")
    if state == 2:
        notes.append("the database was not shut down cleanly (likely Windows Search was running when the image was "
                     "taken, or it stopped without closing the database): read as its pages are; "
                     "changes held only in its transaction logs (MSS*.log) are not applied")
    fh.seek(0)
    db = ESE(fh)
    table = order = None
    for table_name, order in TABLES:
        try:
            table = db.table(table_name)
            break
        except Exception:
            continue
    if table is None:
        raise ValueError(f"no {' or '.join(t for t, _ in TABLES)} table: not a Windows Search index, or a newer one")
    # A property's column by its name, with Windows 10's ID prefix ("4447-", "15F-") taken off
    columns = {re.sub(r"^[0-9A-F]+F?-", "", c.name): c.name for c in table.columns}
    wanted = []
    for logical, name, kind in PROPERTIES:
        actual = next((columns[n] for n in logical.split("|") if n in columns), None)
        if actual is not None:
            wanted.append((actual, name, kind))
    summary = columns.get("System_Search_AutoSummary")
    undecoded = 0
    for n, record in enumerate(table.records()):
        if n >= MAX_RECORDS:
            notes.append(f"more than {MAX_RECORDS} records: the rest are not listed")
            break
        row = {name: None for _, name, _ in PROPERTIES}
        for column, name, kind in wanted:
            try:
                row[name] = _value(record.get(column), kind, order)
            except Exception:
                row[name] = None
        row["text"] = None
        if with_text and summary:
            try:
                row["text"] = text(record.get(summary))
            except Exception:
                undecoded += 1
        yield row
    if undecoded:
        notes.append(f"{undecoded} item(s)' indexed text could not be decoded")


def is_index(row) -> bool:
    """Whether a file of a folder that is looked through is an index, by its name."""
    name = row["name"].lower()
    return name in ("windows.edb", "windows.db") or re.fullmatch(r"s-1-[0-9-]+\.(?:edb|db)", name) is not None


def of_accounts(index) -> tuple[list, bool]:
    """(the live indexes that Windows keeps for one account each, in its roaming profile, whether more were left out)."""
    found = []
    for row in index.db.execute("SELECT * FROM entries WHERE deleted = 0 AND kind = 'file' AND (name LIKE 's-1-%.edb' OR name LIKE 's-1-%.db') "
                                "ORDER BY path"):
        if ACCOUNT.fullmatch(row["path"]):
            if len(found) == MAX_ACCOUNTS:
                return found, True
            found.append(row)
    return found, False


def read_entry(files_module, volume, index, row, notes: list):
    """Each item of the index in `row`, a file of the volume: Windows.edb, or Windows.db with its write-ahead log."""
    fh, _, _ = files_module.open_entry(volume, row)
    head = fh.read(16)
    fh.seek(0)
    if head != SQLITE_MAGIC:
        yield from read(fh, notes)
        return
    wal_rows = [w for w in index.lookup_all(row["path"] + "-wal", case_insensitive=True)
                if not w["deleted"] and w["kind"] == "file" and w["size"]]
    # The -wal is checked and opened on its own: one that cannot be applied is said and left out, and the database
    # read without it, never the database left unread for it (the commit security review of 136dee47)
    wal = open_wal(files_module, volume, wal_rows[0], notes) if wal_rows else None
    out = 0
    try:
        for item in read_sqlite(fh, notes, wal=wal):
            out += 1
            yield item
    except Exception as exc:        # with the -wal, before an item is out: again without it
        if wal is None or out:
            raise
        notes.append(f"read with its write-ahead log failed ({str(exc)[:200]}): read again without it")
        fh.seek(0)
        yield from read_sqlite(fh, notes)


def _sqlite_value(raw, kind: str):
    """A Windows.db value as PROPERTIES' kinds: text stored as SQLite text or UTF-8 bytes, dates, sizes and numbers as
    little-endian bytes (as Stroz Friedberg's sidr and dissect.target read them)."""
    if raw is None:
        return None
    if kind in ("text", "list"):
        if isinstance(raw, (bytes, bytearray)):
            raw = bytes(raw).decode("utf-8", "replace").rstrip("\x00")
        return _value(raw, kind) if raw != "" else None
    if kind in ("int", "bool") and isinstance(raw, (bytes, bytearray)):
        if len(raw) not in (1, 2, 4, 8):
            return None
        number = int.from_bytes(raw, "little", signed=kind == "int" and len(raw) in (2, 4, 8))
        return bool(number) if kind == "bool" else number
    return _value(raw, kind, "<")


MAX_WAL = 1 << 30                # bytes of a Windows.db-wal applied: a larger one is left out, said
WAL_MAGIC = (0x377F0682, 0x377F0683)


def open_wal(files_module, volume, row, notes: list):
    """dissect's WAL for a Windows.db-wal, or None with a note: one larger than MAX_WAL, with a header that is not a
    WAL's or a page size SQLite cannot have, or that fails to open, is not applied."""
    import struct

    from dissect.database.sqlite3 import WAL

    size = row["size"] or 0
    if size > MAX_WAL:
        notes.append(f"its write-ahead log not applied: {size} bytes, larger than {MAX_WAL}")
        return None
    try:
        fh = files_module.open_entry(volume, row)[0]
        header = fh.read(32)
        fh.seek(0)
        if len(header) < 32:
            raise ValueError("shorter than a WAL header")
        magic, _version, page_size = struct.unpack(">III", header[:12])
        if magic not in WAL_MAGIC:
            raise ValueError("not a write-ahead log (no 0x377f0682 header)")
        if page_size < 512 or page_size > 65536 or page_size & (page_size - 1):
            raise ValueError(f"page size {page_size}, not one SQLite has")
        wal = WAL(fh)
    except Exception as exc:
        notes.append(f"its write-ahead log not applied: {str(exc)[:200]}; the database read as it is")
        return None
    notes.append(f"its write-ahead log ({size} bytes) applied")
    return wal


def read_sqlite(fh, notes: list, with_text: bool = True, wal=None):
    """Each item of Windows 11's index, Windows.db (SQLite): SystemIndex_1_PropertyStore's (WorkId, ColumnId, Value)
    rows, one item per WorkId, each column named by SystemIndex_1_PropertyStore_Metadata. Read with dissect's own
    SQLite reader from the image's bytes, streamed: a real index runs to gigabytes (14 GB on a Windows 11 desktop
    seen 2026-12-13). wal: the -wal file beside it, whose committed changes are applied."""
    from .sqlitefix import opened, table

    db = opened(fh, wal)
    try:
        meta = table(db, "SystemIndex_1_PropertyStore_Metadata")
        store = table(db, "SystemIndex_1_PropertyStore")
    except Exception as exc:
        raise ValueError(f"no SystemIndex_1_PropertyStore table: not Windows Search's Windows.db ({str(exc)[:100]})")
    if meta is None or store is None:
        raise ValueError("no SystemIndex_1_PropertyStore table: not Windows Search's Windows.db")
    names = {}
    for n, row in enumerate(meta.rows(("Id", "Name", "UniqueKey"))):
        if n >= 100_000:
            break
        name = row.get("Name") or (row.get("UniqueKey") or "").split("-", 1)[-1]
        if row.get("Id") is not None and isinstance(name, str):
            names[row.get("Id")] = name.replace(".", "_")[:200]
    by_name = {}
    for logical, name, kind in PROPERTIES:
        for candidate in logical.split("|"):
            by_name.setdefault(candidate, (name, kind))
    summary_name = "System_Search_AutoSummary"
    columns = {cid: by_name[n] for cid, n in names.items() if n in by_name}
    summary_ids = {cid for cid, n in names.items() if n == summary_name}
    items = split = 0
    seen_ids: set = set()
    # a sentinel, not None: a first record whose WorkId is NULL compared equal to None, so no row was begun and
    # filling it raised, ending the read of the whole Windows.db (the engineering review's D-437). Such records are
    # listed, their doc_id empty
    current, row_out = object(), None

    def blank(work_id):
        out = {name: None for _, name, _ in PROPERTIES}
        out["doc_id"], out["text"] = work_id, None
        return out

    for record in store.rows(("WorkId", "ColumnId", "Value")):
        work_id = record.get("WorkId")
        if work_id != current:
            if row_out is not None:
                yield row_out
                items += 1
                if items >= MAX_RECORDS:
                    notes.append(f"more than {MAX_RECORDS} items: the rest are not listed")
                    return
            if work_id in seen_ids:
                split += 1            # rows of one item apart: listed as they come, each part its own row
            elif len(seen_ids) < MAX_RECORDS:
                seen_ids.add(work_id)
            current, row_out = work_id, blank(work_id)
        column = record.get("ColumnId")
        raw = record.get("Value")
        if column in columns:
            name, kind = columns[column]
            if name != "doc_id":
                try:
                    row_out[name] = _sqlite_value(raw, kind)
                except Exception:
                    row_out[name] = None
        elif with_text and column in summary_ids and raw is not None:
            value = _sqlite_value(raw, "text")
            row_out["text"] = value[:MAX_TEXT] if value else None
    if row_out is not None:
        yield row_out
    if split:
        notes.append(f"{split} item(s) whose rows are not together in the table: each part listed as its own row, "
                     f"with the same doc_id")
