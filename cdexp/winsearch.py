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
only in its transaction logs (MSS*.log) are not applied, and a note says so. Windows 11's SQLite index (Windows.db) is
not read here.
"""

from __future__ import annotations

import re
import struct

from . import xpress

MAX_RECORDS = 2_000_000
MAX_TEXT = 1 << 20              # characters of indexed text kept
MAX_COMPRESSED = 16 << 20       # bytes of a value inflated
FILETIME_EPOCH = 116_444_736_000_000_000
TABLES = (("SystemIndex_0A", ">"), ("SystemIndex_PropertyStore", "<"))   # (table, byte order of dates and sizes)
DEFAULT = "/ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.edb"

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
    out, at = [], 0
    while at + 2 <= len(data) and len(out) < MAX_TEXT:
        count, high = data[at], data[at + 1]
        out.extend(chr(high << 8 | low) for low in data[at + 2:at + 2 + count])
        at += 2 + count
    return "".join(out)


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
    except OSError:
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
