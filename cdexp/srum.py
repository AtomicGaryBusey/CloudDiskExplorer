"""SRUM, the System Resource Usage Monitor: what each program did, per user, about once an hour, kept for weeks
(Windows 8 and later; /Windows/System32/sru/SRUDB.dat, an ESE database). Often the only record of how much data a
program sent: its network table holds bytes sent and received per program, user and network interface.

Each table is named by its provider's GUID; every row has TimeStamp, AppId and UserId. The IDs are rows of
SruDbIdMapTable: IdType 0 a program's path (\\Device\\HarddiskVolumeN\\...), 1 a service's name, 2 a packaged app's ID
(all UTF-16), 3 a user's SID (binary). TimeStamp is an OLE date (days since 1899-12-30, as a double) in UTC.
Checked on a Windows 11 (build 26200) VM: the app, user and time of 7,208 of the 7,358 rows Windows' own
`powercfg /srumutil` exported matched this reading of the same database's energy table, and its newest rows, written
47 minutes before the copy, are UTC, not local time.
"""

from __future__ import annotations

import math
import struct

from .winsearch import database_state

DEFAULT = "/Windows/System32/sru/SRUDB.dat"
MAX_RECORDS = 2_000_000
OLE_EPOCH = -2_209_161_600          # 1899-12-30 in Unix seconds
FILETIME_EPOCH = 116_444_736_000_000_000

# (table, what it is, {column: output name})
TABLES = {
    "network": ("{973F5D5C-1D90-4944-BE8E-24B94231A174}", "network data usage",
                {"BytesSent": "bytes_sent", "BytesRecvd": "bytes_received", "L2ProfileId": "profile_id"}),
    "app": ("{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}", "application resource usage",
            {"ForegroundCycleTime": "foreground_cycles", "BackgroundCycleTime": "background_cycles",
             "ForegroundBytesRead": "foreground_bytes_read", "ForegroundBytesWritten": "foreground_bytes_written",
             "BackgroundBytesRead": "background_bytes_read", "BackgroundBytesWritten": "background_bytes_written"}),
    "connectivity": ("{DD6636C4-8929-4683-974E-22C046A43763}", "network connectivity",
                     {"ConnectedTime": "connected_seconds", "L2ProfileId": "profile_id"}),
}
# IANA ifType, from an interface LUID's top 16 bits
IF_TYPES = {6: "Ethernet", 71: "Wi-Fi", 243: "mobile broadband", 244: "mobile broadband", 24: "loopback",
            131: "tunnel", 53: "virtual"}
ID_KINDS = {0: "program", 1: "service", 2: "packaged app", 3: "user"}


def ole_date(raw) -> int | None:
    """An ESE DateTime column (an OLE date: days since 1899-12-30 as a double, which dissect hands over as the
    integer of its bits) in nanoseconds since 1970, or None."""
    if raw is None:
        return None
    days = struct.unpack("<d", struct.pack("<q", raw))[0] if isinstance(raw, int) else float(raw)
    if not math.isfinite(days) or not 1 <= days <= 2_958_465:       # 1900-01-01 to 9999-12-31
        return None
    # to the microsecond: a double holds days to about 0.6 µs at these dates, and seconds × 1e9 would go past its
    # 53 bits and print residue (.000000512)
    return round((OLE_EPOCH + days * 86_400) * 1_000_000) * 1000


def filetime(value) -> int | None:
    if not isinstance(value, int) or value < FILETIME_EPOCH // 2 or value >= 0x7FFFFFFFFFFFFFFF:
        return None
    return (value - FILETIME_EPOCH) * 100


def sid(blob: bytes) -> str | None:
    """A binary SID as text (S-1-5-21-...), or None when the bytes are not one."""
    if len(blob) < 8 or blob[0] != 1 or blob[1] > 15 or len(blob) < 8 + 4 * blob[1]:
        return None
    authority = int.from_bytes(blob[2:8], "big")
    return f"S-1-{authority}" + "".join(f"-{n}" for n in struct.unpack_from(f"<{blob[1]}I", blob, 8))


def interface(luid) -> str | None:
    if not isinstance(luid, int) or luid <= 0:
        return None
    kind = luid >> 48
    return f"{IF_TYPES.get(kind, f'ifType {kind}')} (LUID {luid:#x})"


def id_map(db, notes: list) -> dict[int, tuple[str, str]]:
    """{id: (kind, name)} from SruDbIdMapTable."""
    found = {}
    try:
        table = db.table("SruDbIdMapTable")
    except Exception:
        notes.append("no SruDbIdMapTable: programs and users are shown by number")
        return found
    for n, record in enumerate(table.records()):
        if n >= MAX_RECORDS:
            notes.append(f"more than {MAX_RECORDS} IDs: the rest are shown by number")
            break
        try:
            kind, index, blob = record.get("IdType"), record.get("IdIndex"), record.get("IdBlob")
        except Exception:
            continue
        if not isinstance(index, int) or not blob:
            continue
        blob = bytes(blob)
        name = sid(blob) if kind == 3 else blob.decode("utf-16-le", "replace").rstrip("\x00")
        if name:
            found[index] = (ID_KINDS.get(kind, f"type {kind}"), name)
    return found


def _records(table, notes: list, what: str):
    """A table's records, read until one cannot be: a damaged page past the first rows raised out of read() and ended
    every table after it unread (the engineering review's D-416). It ends this table's rows, said in the notes."""
    read = 0
    try:
        for record in table.records():
            yield record
            read += 1
    except Exception as exc:     # dissect's ESE reader raises its own and Python's errors on a damaged page
        notes.append(f"{what}: its rows stopped being read after {read} ({type(exc).__name__}); the rest of this "
                     f"table is not listed")


def read(fh, wanted: list[str], notes: list):
    """The rows of the tables named in `wanted` (keys of TABLES), each a dict: table, time, app, app_kind, user,
    and the table's own figures."""
    from dissect.database.ese import ESE

    state = database_state(fh)
    if state is None:
        raise ValueError("not an ESE database (no 0x89abcdef signature)")
    if state == 2:
        notes.append("the database was not shut down cleanly (Windows had it open): read as its pages are; rows held "
                     "only in its transaction logs (SRU*.log) are not applied")
    fh.seek(0)
    db = ESE(fh)
    ids = id_map(db, notes)
    count = 0
    for key in wanted:
        name, what, columns = TABLES[key]
        try:
            table = db.table(name)
        except Exception:
            notes.append(f"no {what} table ({name})")
            continue
        present = {c.name for c in table.columns}
        for record in _records(table, notes, what):
            count += 1
            if count > MAX_RECORDS:
                notes.append(f"more than {MAX_RECORDS} rows: the rest are not listed")
                return
            row = {"table": key, "time": None, "app": None, "app_kind": None, "user": None, "interface": None,
                   "connected_since": None}
            try:
                row["time"] = ole_date(record.get("TimeStamp"))
                app, user = record.get("AppId"), record.get("UserId")
            except Exception:
                notes.append(f"{what}: a row that cannot be read")
                continue
            if app is not None:
                row["app_kind"], row["app"] = ids.get(app, (None, f"#{app}"))
            if user is not None:
                row["user"] = ids.get(user, (None, f"#{user}"))[1]
            for column, out in columns.items():
                row[out] = _get(record, column) if column in present else None
            if "InterfaceLuid" in present:
                row["interface"] = interface(_get(record, "InterfaceLuid"))
            if "ConnectStartTime" in present:
                row["connected_since"] = filetime(_get(record, "ConnectStartTime"))
            yield row


def _get(record, column):
    try:
        value = record.get(column)
    except Exception:
        return None
    return value if isinstance(value, (int, float)) else None
