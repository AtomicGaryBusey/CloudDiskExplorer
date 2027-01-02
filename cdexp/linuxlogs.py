"""Linux login records: utmp, wtmp and btmp (who logged in, from where, when), lastlog and lastlog2 (each account's
last login).

utmp (/run/utmp: who is logged in now), wtmp (/var/log/wtmp: every login, logout, boot and shutdown) and btmp
(/var/log/btmp: failed logins) are arrays of the same 384-byte record (glibc on x86_64 and on 32-bit x86, whose
`struct utmp` keeps 32-bit times for this file):

    ut_type (2, then 2 bytes of padding), ut_pid (4), ut_line (32), ut_id (4), ut_user (32), ut_host (256),
    ut_exit (termination and exit status, 2 + 2), ut_session (4), ut_tv (seconds and microseconds, 4 + 4, UTC),
    ut_addr_v6 (16: an IPv4 address in the first 4 bytes and zeros after, or an IPv6 address), and 20 unused bytes.

On 64-bit ARM (and RISC-V and LoongArch), which never had 32-bit programs to agree with, glibc keeps ut_session and
both halves of ut_tv in 8 bytes each, and the record is 400 bytes. Nothing in a file says which it is: _layout tells
them apart by the records themselves.

lastlog (/var/log/lastlog) is a sparse file of 292-byte records indexed by uid: ll_time (4, UTC), ll_line (32),
ll_host (256); an account that never logged in reads as zeros. Where utmp's record is 400 bytes, ll_time is 8 and the
record 296. lastlog2 (/var/lib/lastlog/lastlog2.db, util-linux
2.40 on) is SQLite: table Lastlog2 (Name, Time, TTY, RemoteHost, Service).

A trailing record cut short (a file copied while being written, or truncated) is reported, never raised. Read from
the evidence as bytes; nothing here writes.
"""

from __future__ import annotations

import io
import ipaddress
import struct
from dataclasses import dataclass

from . import unixtext

UTMP = struct.Struct("<hxxi32s4s32s256shhiii16s20x")
UTMP_SIZE = UTMP.size                # 384
UTMP64 = struct.Struct("<hxxi32s4s32s256shhqqq16s24x")
UTMP64_SIZE = UTMP64.size            # 400
LASTLOG = struct.Struct("<i32s256s")
LASTLOG_SIZE = LASTLOG.size          # 292
LASTLOG64 = struct.Struct("<q32s256s")
LASTLOG64_SIZE = LASTLOG64.size      # 296
UTMP_SHAPE = struct.Struct("<h342xi36x")        # ut_type and microseconds of a 384-byte record
UTMP64_SHAPE = struct.Struct("<h334xqqq40x")    # ut_type, ut_session, seconds and microseconds of a 400-byte one
WIDE_RECORDS = "-byte records with 64-bit times (glibc on 64-bit ARM, RISC-V and LoongArch)"   # told; no problem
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
    text = unixtext.text(raw.split(b"\0", 1)[0])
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


def _layout(size: int, short: tuple[int, int], long: tuple[int, int], told: list[str]) -> bool:
    """Whether a file of `size` bytes holds the 64-bit-time records: short and long are each layout's record size and
    how many of the file's records make sense read so. Read in the wrong one, a record's fields fall on another's
    bytes, and all but a few in a whole file make none. A tie goes to the size the file is a multiple of, then to the
    common layout, and is said."""
    if short[1] != long[1]:
        return long[1] > short[1]
    wide = size % long[0] == 0 and size % short[0] != 0
    if short[1]:
        told.append(f"the records fit {short[0]} bytes (x86) and {long[0]} (64-bit ARM) equally well: read as "
                    f"{long[0] if wide else short[0]}")
    return wide


def _utmp_is_64(data: bytes, told: list[str]) -> bool:
    view = memoryview(data)
    short = sum(1 <= kind <= 9 and 0 <= usec < 1_000_000
                for kind, usec in UTMP_SHAPE.iter_unpack(view[:len(data) // UTMP_SIZE * UTMP_SIZE]))
    long = sum(1 <= kind <= 9 and 0 <= usec < 1_000_000 and -1 << 31 <= session < 1 << 31
               for kind, session, _sec, usec in
               UTMP64_SHAPE.iter_unpack(view[:len(data) // UTMP64_SIZE * UTMP64_SIZE]))
    return _layout(len(data), (UTMP_SIZE, short), (UTMP64_SIZE, long), told)


def read_utmp(data: bytes, told: list[str] | None = None):
    """Login records from a utmp, wtmp or btmp file's bytes, of either size (384 or 400 bytes). All-zero records
    (unused slots) are skipped; a short trailing record is reported in `told`."""
    told = told if told is not None else []
    wide = _utmp_is_64(data, told)
    shape, length = (UTMP64, UTMP64_SIZE) if wide else (UTMP, UTMP_SIZE)
    if wide:
        told.append(f"read as {length}{WIDE_RECORDS}")
    whole, rest = divmod(len(data), length)
    if rest:
        told.append(f"the last {rest} bytes are a record cut short (not a multiple of {length}); not read")
    empty = 0
    for number in range(whole):
        raw = data[number * length:(number + 1) * length]
        if not any(raw):
            empty += 1
            continue
        (ut_type, pid, line, ut_id, user, host, termination, status, session, sec, usec, addr) = shape.unpack(raw)
        note = None
        if ut_type not in UT_TYPES:
            note = f"unknown record type {ut_type}: not a glibc utmp record of this layout"
        if not 0 <= usec < 1_000_000:
            note = ", ".join(filter(None, [note, f"microseconds out of range ({usec})"]))
            usec = 0
        if not wide:
            sec &= 0xFFFFFFFF       # 32 bits, counted from 1970 to 2106 (glibc 2.40 made the field unsigned)
        yield Login(record=number, type=UT_TYPES.get(ut_type, str(ut_type)),
                    time_ns=sec * 1_000_000_000 + usec * 1000 if sec or usec else None,
                    user=_text(user), line=_text(line), id=_text(ut_id), host=_text(host), address=_address(addr),
                    pid=pid, session=session,
                    exit=f"{termination}/{status}" if termination or status else None, note=note)
    if empty:
        told.append(f"{empty} empty record(s) (all zeros) skipped")


def _lastlog_fits(data: bytes, shape: struct.Struct) -> int:
    """How many records make sense read so: a time from 1901 to 2106, and nothing after the NUL that ends each text."""
    zeros, fits = bytes(shape.size), 0
    for at in range(0, len(data) - shape.size + 1, shape.size):
        raw = data[at:at + shape.size]
        if raw != zeros:
            sec, line, host = shape.unpack(raw)
            fits += sec != 0 and -1 << 31 <= sec < 1 << 32 and not any(
                text.partition(b"\0")[2].strip(b"\0") for text in (line, host))
    return fits


def read_lastlog(data: bytes, told: list[str] | None = None):
    """Each account's last login from a lastlog file's bytes, of either record size (292 or 296 bytes): the record's index is the uid; zero records (accounts
    that never logged in, and the holes of the sparse file) are skipped."""
    told = told if told is not None else []
    wide = _layout(len(data), (LASTLOG_SIZE, _lastlog_fits(data, LASTLOG)),
                   (LASTLOG64_SIZE, _lastlog_fits(data, LASTLOG64)), told)
    shape, length = (LASTLOG64, LASTLOG64_SIZE) if wide else (LASTLOG, LASTLOG_SIZE)
    if wide:
        told.append(f"read as {length}{WIDE_RECORDS}")
    whole, rest = divmod(len(data), length)
    if rest:
        told.append(f"the last {rest} bytes are a record cut short (not a multiple of {length}); not read")
    for uid in range(whole):
        raw = data[uid * length:(uid + 1) * length]
        if not any(raw):
            continue
        sec, line, host = shape.unpack(raw)
        if not wide:
            sec &= 0xFFFFFFFF
        yield Login(record=uid, type="LASTLOG", uid=uid,
                    time_ns=sec * 1_000_000_000 if sec else None, line=_text(line), host=_text(host))


def read_lastlog2(data: bytes, told: list[str] | None = None):
    """Each account's last login from a lastlog2 SQLite database's bytes (through dissect.database)."""
    from .sqlitefix import opened, table as table_of

    told = told if told is not None else []
    try:
        db = opened(io.BytesIO(data))
        table = table_of(db, "Lastlog2")
    except Exception as exc:   # a damaged database fails anywhere in the parser
        told.append(f"not a readable lastlog2 database: {exc}")
        return
    if table is None:
        told.append("no Lastlog2 table: not a lastlog2 database")
        return
    try:
        for number, row in enumerate(table.rows(("Name", "Time", "TTY", "RemoteHost", "Service"))):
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
