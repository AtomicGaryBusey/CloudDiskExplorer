"""Linux login records: utmp, wtmp and btmp (who logged in, from where, when), lastlog and lastlog2 (each account's
last login).

utmp (/run/utmp: who is logged in now), wtmp (/var/log/wtmp: every login, logout, boot and shutdown) and btmp
(/var/log/btmp: failed logins) are arrays of the same 384-byte record (glibc on x86_64 and on 32-bit x86, whose
`struct utmp` keeps 32-bit times for this file):

    ut_type (2, then 2 bytes of padding), ut_pid (4), ut_line (32), ut_id (4), ut_user (32), ut_host (256),
    ut_exit (termination and exit status, 2 + 2), ut_session (4), ut_tv (seconds and microseconds, 4 + 4, UTC),
    ut_addr_v6 (16: an IPv4 address in the first 4 bytes and zeros after, or an IPv6 address), and 20 unused bytes.

lastlog (/var/log/lastlog) is a sparse file of 292-byte records indexed by uid: ll_time (4, UTC), ll_line (32),
ll_host (256); an account that never logged in reads as zeros. lastlog2 (/var/lib/lastlog/lastlog2.db, util-linux
2.40 on) is SQLite: table Lastlog2 (Name, Time, TTY, RemoteHost, Service).

A trailing record cut short (a file copied while being written, or truncated) is reported, never raised. Read from
the evidence as bytes; nothing here writes.
"""

from __future__ import annotations

import io
import ipaddress
import struct
from dataclasses import dataclass

UTMP = struct.Struct("<hxxi32s4s32s256shhiii16s20x")
UTMP_SIZE = UTMP.size                # 384
LASTLOG = struct.Struct("<i32s256s")
LASTLOG_SIZE = LASTLOG.size          # 292
MAX_LOGIN_FILE = 512 << 20           # a login file larger than this is not read (1.4 million wtmp records)
MAX_LASTLOG_ROWS = 100_000           # lastlog2 rows read at most
UT_TYPES = {0: "EMPTY", 1: "RUN_LVL", 2: "BOOT_TIME", 3: "NEW_TIME", 4: "OLD_TIME", 5: "INIT_PROCESS",
            6: "LOGIN_PROCESS", 7: "USER_PROCESS", 8: "DEAD_PROCESS", 9: "ACCOUNTING"}


@dataclass
class Login:
    record: int                     # the record's number in its file (lastlog: the uid)
    type: str                       # a UT_TYPES name, or "LASTLOG"
    time_ns: int | None             # UTC, ns since 1970; None when not recorded
    user: str | None = None
    line: str | None = None         # the terminal (pts/0, tty1, ssh:notty)
    id: str | None = None           # the inittab id or terminal suffix
    host: str | None = None         # the remote host, or the kernel version on a boot record
    address: str | None = None      # from ut_addr_v6
    pid: int | None = None
    session: int | None = None
    exit: str | None = None         # "termination/exit" of a DEAD_PROCESS record, when not zero
    uid: int | None = None          # lastlog: the account's uid
    service: str | None = None      # lastlog2: the PAM service
    note: str | None = None


def _text(raw: bytes) -> str | None:
    text = raw.split(b"\0", 1)[0].decode("utf-8", "replace")
    return text or None


def _address(raw: bytes) -> str | None:
    if not any(raw):
        return None
    # glibc keeps an IPv4 address in the first word and the rest zero, so an IPv6 address whose low 96 bits are zero
    # reads the same. One whose first byte is 0xF0 or more cannot be IPv4 a host had (240.0.0.0/4 is reserved), and
    # is IPv6: fe80:: (link-local) read as 254.128.0.0 (the engineering review's D-408)
    if not any(raw[4:]) and raw[0] < 0xF0:
        return str(ipaddress.IPv4Address(raw[:4]))
    return str(ipaddress.IPv6Address(raw))


def read_utmp(data: bytes, told: list[str] | None = None):
    """Login records from a utmp, wtmp or btmp file's bytes. All-zero records (unused slots) are skipped; a short
    trailing record is reported in `told`."""
    told = told if told is not None else []
    whole, rest = divmod(len(data), UTMP_SIZE)
    if rest:
        told.append(f"the last {rest} bytes are a record cut short (not a multiple of {UTMP_SIZE}); not read")
    empty = 0
    for number in range(whole):
        raw = data[number * UTMP_SIZE:(number + 1) * UTMP_SIZE]
        if not any(raw):
            empty += 1
            continue
        (ut_type, pid, line, ut_id, user, host, termination, status, session, sec, usec, addr) = UTMP.unpack(raw)
        note = None
        if ut_type not in UT_TYPES:
            note = f"unknown record type {ut_type}: not a glibc utmp record of this layout"
        if not 0 <= usec < 1_000_000:
            note = ", ".join(filter(None, [note, f"microseconds out of range ({usec})"]))
            usec = 0
        yield Login(record=number, type=UT_TYPES.get(ut_type, str(ut_type)),
                    time_ns=(sec & 0xFFFFFFFF) * 1_000_000_000 + usec * 1000 if sec or usec else None,
                    user=_text(user), line=_text(line), id=_text(ut_id), host=_text(host), address=_address(addr),
                    pid=pid, session=session,
                    exit=f"{termination}/{status}" if termination or status else None, note=note)
    if empty:
        told.append(f"{empty} empty record(s) (all zeros) skipped")


def read_lastlog(data: bytes, told: list[str] | None = None):
    """Each account's last login from a lastlog file's bytes: the record's index is the uid; zero records (accounts
    that never logged in, and the holes of the sparse file) are skipped."""
    told = told if told is not None else []
    whole, rest = divmod(len(data), LASTLOG_SIZE)
    if rest:
        told.append(f"the last {rest} bytes are a record cut short (not a multiple of {LASTLOG_SIZE}); not read")
    for uid in range(whole):
        raw = data[uid * LASTLOG_SIZE:(uid + 1) * LASTLOG_SIZE]
        if not any(raw):
            continue
        sec, line, host = LASTLOG.unpack(raw)
        yield Login(record=uid, type="LASTLOG", uid=uid,
                    time_ns=(sec & 0xFFFFFFFF) * 1_000_000_000 if sec else None, line=_text(line), host=_text(host))


def read_lastlog2(data: bytes, told: list[str] | None = None):
    """Each account's last login from a lastlog2 SQLite database's bytes (through dissect.database)."""
    from dissect.database.sqlite3 import SQLite3

    told = told if told is not None else []
    try:
        db = SQLite3(io.BytesIO(data))
        table = db.table("Lastlog2")
    except Exception as exc:   # a damaged database fails anywhere in the parser
        told.append(f"not a readable lastlog2 database: {exc}")
        return
    if table is None:
        told.append("no Lastlog2 table: not a lastlog2 database")
        return
    try:
        for number, row in enumerate(table.rows()):
            if number >= MAX_LASTLOG_ROWS:
                told.append(f"more than {MAX_LASTLOG_ROWS} rows; the rest not read")
                break
            values = {}
            for name in ("Name", "Time", "TTY", "RemoteHost", "Service"):
                try:
                    values[name] = row[name]
                except Exception:
                    values[name] = None
            sec = values["Time"]
            note = None
            if sec is not None and not isinstance(sec, int):
                note, sec = f"Time is not a number: {str(sec)[:40]}", None
            text = {k: (str(v) if v is not None else None) for k, v in values.items() if k != "Time"}
            yield Login(record=number, type="LASTLOG2", time_ns=sec * 1_000_000_000 if sec else None,
                        user=text["Name"], line=text["TTY"], host=text["RemoteHost"], service=text["Service"],
                        note=note)
    except Exception as exc:
        told.append(f"stopped reading the Lastlog2 table: {exc}")


def kind_of(name: str) -> str | None:
    """Which reader a login file's name calls for: utmp (utmp, wtmp, btmp and their rotations), lastlog, lastlog2."""
    lower = name.lower()
    if lower.startswith("lastlog2") or lower.endswith(".db") and "lastlog" in lower:
        return "lastlog2"
    if lower.startswith("lastlog"):
        return "lastlog"
    if lower.startswith(("wtmp", "btmp", "utmp")):
        return "utmp"
    return None


def read(kind: str, data: bytes, told: list[str] | None = None):
    return {"utmp": read_utmp, "lastlog": read_lastlog, "lastlog2": read_lastlog2}[kind](data, told)
