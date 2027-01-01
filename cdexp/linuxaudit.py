"""The Linux audit log (/var/log/audit/audit.log, auditd): sign-ins, commands, file access, account changes and refusals,
as the kernel and programs such as sudo and sshd recorded them.

One line is one record, and one event is every record of one time and serial number:

    [node=NAME ]type=SYSCALL msg=audit(1790000000.123:4711): arch=c00000b7 syscall=221 success=yes ... exe="/usr/bin/id"

Read in the source of audit-userspace 4.0.2 and Linux 6.8 (docs/design/linux-audit-log.md):

- A value is in quotation marks, or in hex without them when it holds a space, a quotation mark, a control character or a
  byte past 0x7E. Which fields can be hex is a list, never told from how a value looks: an account can be named deadbeef.
- After byte 0x1D come the names of the numbers before it (AUID="alex"), which auditd looked up at the time.
- A program's own record has its text in msg='...'. The program chose that text, which can look like any field: the ids
  are taken from outside it alone.
- The serial numbers start again at each boot. auditd's own records (DAEMON_START and others) have numbers of their own.
- A system call's record has the time at which the call began and the number given when it was written, so a call that
  waited has an older time than the records before it.

Whoever had root can have written any of it. Text that somebody typed (TTY, USER_TTY) is never given: only that it is
there, and its length. Every count and length here comes from the evidence, and has a bound.
"""
from __future__ import annotations

import ipaddress
import lzma
import re
import shlex
import zlib
from collections import Counter, OrderedDict, deque
from dataclasses import dataclass, field

from . import bounded, zstdframe

FOLDER = "/var/log/audit"
NAME = re.compile(r"^(audit\.log)(?:\.(\d{1,6}))?(?:\.(gz|xz|zst))?$")
MAX_FILE = 2 << 30              # bytes of one log read, decompressed
MAX_ZST = 64 << 20              # bytes of a .zst log read: it is held whole, before and after
MAX_MEMBERS = 10_000            # of one .gz or .xz, one after another
STEP = 64 << 10                 # bytes of a .gz or .xz decompressed at a time
MAX_LINE = 64 << 10             # bytes of a line: auditd's own limit is 8,970
MAX_RECORDS = 4096              # records of one event kept; the rest are counted
MAX_EVENT = 16 << 20            # bytes of one event's records kept, in memory (see FIELD_COST)
MAX_HELD = 64 << 20             # bytes of all open events
FIELD_COST = 200                # bytes of memory that a field takes beside its text: a line of 64 KiB can have 20,000 of them
WINDOW = 200                    # events open at once: records of several are mixed, a few lines apart
MAX_SEEN = 100_000              # events remembered, to tell one that comes again
MAX_ARGS = 10_000               # arguments of one command joined
MAX_PATHS = 100                 # paths of one event in its row
MAX_TEXT = 8000                 # characters of a command or of `message` in a row
MAX_NODES = 1000                # machines whose numbering is followed
MAX_GAPS = 1000                 # gaps in the numbering still open, as a late record can fill one
LATE = 1000                     # numbers after a gap at which it is given
CLOCK = 1_000_000_000           # ns that records written at once may lie apart

LINE = re.compile(r"(?:node=(\S{1,255}) )?type=([\w\[\]-]{1,64}) msg=audit\((\d{1,12})\.(\d{3}):(\d{1,20})\): ?(.*)", re.S | re.ASCII)
FIELD = re.compile(r"""(?<![^\s"'])([^\s="']{1,64})=("[^"]*"|'[^']*'|[^\s]*)""")
NOT_SET = ("4294967295", "-1", "unset")

# the fields whose unquoted value is hex (auparse/typetab.h: escaped, path, key and proctitle types)
HEX = frozenset("""path comm exe file name watch cwd cmd acct dir key vm old-chardev new-chardev old-disk new-disk old-fs new-fs old-net new-net
    device cgroup apparmor operation denied_mask info profile requested_mask old-rng new-rng ocomm proctitle grp new_group""".split())
IDS = ("auid", "uid", "euid", "ses", "pid", "ppid")
TYPED = ("TTY", "USER_TTY")
# All that is given of such a record: these fields in this order, each in the form that the kernel writes, to the first thing that is not the
# next of them. What comes after that can be typed text, whatever it looks like. (Linux 3.10 to 6.17: drivers/tty/tty_audit.c, tty_audit_log,
# and kernel/audit.c, audit_log_common_recv_msg. A name has at most 15 bytes, and is in hex if one of them is no printing character, a space or
# a quotation mark: audit_string_contains_control.)
_ID = r"\d{1,10}|-1|unset"
_TYPED_FORM = {
    "TTY": (("pid", _ID), ("uid", _ID), ("auid", _ID), ("ses", _ID), ("major", _ID), ("minor", _ID),
            ("comm", r'"[\x21\x23-\x7e]{0,15}"|(?:[0-9A-Fa-f]{2}){1,15}')),
    "USER_TTY": (("pid", _ID), ("uid", _ID), ("auid", _ID), ("ses", _ID), ("subj", r"[\w.:,/-]{1,255}")),
}
TYPED_SAFE = {kind: [(name, re.compile(rf"{name}=({form})(?: +|\Z)", re.ASCII)) for name, form in fields] for kind, fields in _TYPED_FORM.items()}
# numbers auditd or the kernel log gives for a type that they have no name for, and that matter here
NUMBERS = {"1319": "TTY", "1124": "USER_TTY", "1300": "SYSCALL", "1302": "PATH", "1305": "CONFIG_CHANGE", "1307": "CWD", "1309": "EXECVE",
           "1320": "EOE", "1327": "PROCTITLE", "1400": "AVC"}

ARCHES = {"c000003e": "x86_64", "c00000b7": "aarch64", "40000003": "i386", "40000028": "arm", "c00000f3": "riscv64",
          "c0000015": "ppc64le", "80000016": "s390x"}
_CALLS = """execve:59,221 execveat:322,281 connect:42,203 accept:43,202 accept4:288,242 bind:49,200 open:2, openat:257,56
    openat2:437,437 creat:85, unlink:87, unlinkat:263,35 rename:82, renameat:264,38 renameat2:316,276 chmod:90, fchmod:91,52
    fchmodat:268,53 chown:92, fchown:93,55 lchown:94, fchownat:260,54 setxattr:188,5 lsetxattr:189,6 fsetxattr:190,7
    removexattr:197,14 truncate:76,45 ftruncate:77,46 mount:165,40 umount2:166,39 init_module:175,105 finit_module:313,273
    delete_module:176,106 ptrace:101,117 kill:62,129 setuid:105,146 setgid:106,144 setreuid:113,145 setresuid:117,147
    settimeofday:164,170 clock_settime:227,112 adjtimex:159,171 sethostname:170,161 mkdir:83, mkdirat:258,34 rmdir:84,
    mknod:133, mknodat:259,33 link:86, linkat:265,37 symlink:88, symlinkat:266,36 bpf:321,280 socket:41,198 sendto:44,206
    sendmsg:46,211 clone:56,220 fork:57, vfork:58, clone3:435,435 exit_group:231,94"""
SYSCALLS: dict[str, dict[str, str]] = {"x86_64": {}, "aarch64": {}}
for _call in _CALLS.split():
    _name, _, _both = _call.partition(":")
    for _arch, _number in zip(SYSCALLS, _both.split(",")):
        if _number:
            SYSCALLS[_arch][_number] = _name

# the word for an event, by the first of these whose types it has one of; a type's own name is in `types` all the same
KINDS = (
    ("typed input", TYPED),
    ("denied", ("USER_AVC", "SELINUX_ERR", "USER_SELINUX_ERR", "SECCOMP", "APPARMOR_DENIED", "APPARMOR_KILL")),
    ("audit settings", ("CONFIG_CHANGE", "FEATURE_CHANGE", "DAEMON_START", "DAEMON_END", "DAEMON_ABORT", "DAEMON_CONFIG", "DAEMON_RECONFIG",
                        "DAEMON_ROTATE", "DAEMON_RESUME", "DAEMON_ACCEPT", "DAEMON_CLOSE", "DAEMON_ERR")),
    ("command", ("EXECVE", "USER_CMD")),
    ("login", ("USER_LOGIN", "LOGIN")),
    ("logout", ("USER_LOGOUT",)),
    ("sign-in check", ("USER_AUTH", "USER_ACCT", "USER_ERR")),
    ("session", ("USER_START", "USER_END", "CRED_ACQ", "CRED_DISP", "CRED_REFR", "USER_ROLE_CHANGE")),
    ("account change", ("ADD_USER", "DEL_USER", "ADD_GROUP", "DEL_GROUP", "USER_MGMT", "GRP_MGMT", "USER_CHAUTHTOK", "GRP_CHAUTHTOK", "ACCT_LOCK",
                        "ACCT_UNLOCK", "CHGRP_ID", "CHUSER_ID", "GRP_AUTH", "ROLE_ASSIGN", "ROLE_REMOVE", "ROLE_MODIFY")),
    ("service", ("SERVICE_START", "SERVICE_STOP")),
    ("boot or shutdown", ("SYSTEM_BOOT", "SYSTEM_SHUTDOWN", "SYSTEM_RUNLEVEL")),
    ("software", ("SOFTWARE_UPDATE",)),
    ("kernel module", ("KERN_MODULE",)),
    ("clock", ("TIME_INJOFFSET", "TIME_ADJNTPVAL")),
    ("network", ("SOCKADDR", "NETFILTER_CFG", "NETFILTER_PKT")),
    ("file", ("PATH", "CWD", "FS_WATCH", "FS_INODE", "FANOTIFY", "OPENAT2")),
)
KIND_BEGINS = (("ANOM_", "anomaly"), ("RESP_", "anomaly"), ("INTEGRITY_", "integrity"), ("VIRT_", "virtual machine"), ("MAC_", "security policy"))
LOST = "lost records"
KIND_NAMES = tuple(dict.fromkeys([k for k, _ in KINDS] + [k for _, k in KIND_BEGINS] + [LOST, "other"]))
ASIDE = ("file", "other")       # left out unless asked for: there can be millions

COLUMNS = ["time", "serial", "node", "kind", "types", "result", "auid", "auid_name", "uid", "uid_name", "euid", "account", "session", "tty",
           "address", "pid", "ppid", "comm", "exe", "command", "command_from", "cwd", "paths", "syscall", "exit", "key", "message", "records",
           "source", "line", "note"]
RECORD_COLUMNS = ["time", "serial", "node", "type", "fields", "source", "line", "note"]


@dataclass
class Record:
    type: str
    fields: list                    # (name, value as written), from outside a program's own text
    said: list                      # the same, from inside msg='...'
    names: dict                     # {NAME: value}, auditd's own after 0x1D
    line: int
    source: str
    words: str = ""                 # what is no NAME=VALUE ("avc:  denied  { read } for")


@dataclass
class Event:
    key: tuple                      # (node, seconds, milliseconds, serial)
    records: list = field(default_factory=list)
    size: int = 0
    dropped: int = 0                # records past the limits, counted
    notes: list = field(default_factory=list)
    single: bool = False            # one that its one record ends

    @property
    def ns(self) -> int:
        return self.key[1] * 1_000_000_000 + self.key[2] * 1_000_000


def _type(name: str) -> str:
    """A record's type, however it is written: no form of it may pass by TYPED."""
    number = re.fullmatch(r"(?:UNKNOWN\[)?0*(\d{1,10})\]?", name.upper(), re.ASCII)
    return NUMBERS.get(number[1], name.upper()) if number else name.upper()


def _fields(text: str) -> tuple[list, str]:
    """(NAME=VALUE pairs in order, the other words) of a record's text."""
    found, words, at = [], [], 0
    for m in FIELD.finditer(text):
        words.append(text[at:m.start()])
        found.append((m[1], m[2]))
        at = m.end()
    words.append(text[at:])
    return found, " ".join(" ".join(words).split())


def _number(raw: str) -> int | None:
    """A count as the log writes it. str.isdigit is true for more (a raised 2), which int() refuses."""
    return int(raw[:18]) if raw.isascii() and raw.isdigit() else None


def _typed(kind: str, rest: str) -> list:
    """What may be known of a record of typed text: TYPED_SAFE's fields, and as `data` all from where the text begins."""
    found = []
    at = 4 if kind == "TTY" and rest.startswith("tty ") else 0
    for name, form in TYPED_SAFE[kind]:
        if (m := form.match(rest, at)) is None:
            break
        found.append((name, m[1]))
        at = m.end()
    held = rest[at:]
    return [*found, ("data", held[begin + 5:] if (begin := held.find("data=")) >= 0 else held)]


def parse(line: str, number: int, source: str) -> tuple[tuple, Record] | None:
    """((node, seconds, milliseconds, serial), the record) of a line, or None where it is no record."""
    m = LINE.fullmatch(line)
    if m is None:
        return None
    node, name, sec, milli, serial, rest = m.groups()
    key = (node, int(sec), int(milli), int(serial))
    if _type(name) in TYPED:            # before anything is looked for in it: typed text can hold each mark that is looked for below
        return key, Record(_type(name), _typed(_type(name), rest), [], {}, number, source)
    at = 0 if rest.startswith("msg='") else rest.find(" msg='")
    if at >= 0 and (end := rest.rfind("'")) > (begin := rest.index("'", at)):
        # to the last mark of the line: a program can have put one in its text, with more that looks like fields after it
        outside, inside, names = rest[:at], rest[begin + 1:end], rest[end + 1:].lstrip("\x1d")
    else:
        outside, _, names = rest.partition("\x1d")
        inside = ""
    fields, words = _fields(outside)
    said, more = _fields(inside)
    record = Record(_type(name), fields, said, {k: v.strip('"') for k, v in _fields(names)[0]}, number, source, " ".join(filter(None, (words, more))))
    return key, record


def _bytes(raw: str) -> bytes | None:
    """The bytes of a value in hex; None where it is not."""
    if len(raw) < 2 or len(raw) % 2 or not re.fullmatch(r"[0-9A-Fa-f]+", raw):
        return None
    return bytes.fromhex(raw)


def _as_text(data: bytes) -> str:
    return data.decode("utf-8", "backslashreplace")


def value(name: str, raw: str) -> str | None:
    """A field's value as text: without its quotation marks, out of hex where the field can be in hex, and None where the log
    says that it has none. `data` is typed text in every record that has it: its length alone, as a type can be damaged too."""
    if name.lower() == "data":
        return f"({_length(raw)} bytes that can be typed text, not shown)"
    if raw[:1] in ("\"", "'") and raw[-1:] == raw[0] and len(raw) > 1:
        return raw[1:-1]
    if raw in ("", "?", "(null)", "(none)"):
        return None
    if name in HEX and (data := _bytes(raw)) is not None:
        if name == "proctitle":
            return shlex.join(_as_text(part) for part in data.rstrip(b"\0").split(b"\0"))
        return _as_text(data).replace("\x01", ", ") if name == "key" else _as_text(data)
    return raw


def address(raw: str, big: bool = False) -> str | None:
    """A socket address in hex (`saddr`) as text."""
    data = _bytes(raw)
    if data is None or len(data) < 2:
        return None
    family = int.from_bytes(data[:2], "big" if big else "little")
    if family == 2 and len(data) >= 8:
        return f"{ipaddress.IPv4Address(data[4:8])}:{int.from_bytes(data[2:4], 'big')}"
    if family == 10 and len(data) >= 24:
        return f"[{ipaddress.IPv6Address(data[8:24])}]:{int.from_bytes(data[2:4], 'big')}"
    if family == 1:
        path = data[2:]
        return "unix:" + ("@" + _as_text(path[1:].rstrip(b"\0")) if path[:1] == b"\0" else _as_text(path.split(b"\0", 1)[0]))
    return f"address family {family}"


def _length(raw: str) -> int:
    """How many bytes of typed text `data` holds: in quotation marks, in hex, or, in a damaged record, all that is there."""
    if raw[:1] == '"':
        end = raw.rfind('"')
        return end - 1 if end else len(raw) - 1
    return len(raw) // 2 if re.fullmatch(r"[0-9A-Fa-f]*", raw) else len(raw)


def typed_length(record: Record) -> int:
    """How many bytes of typed text a TTY record holds."""
    return _length(next((v for k, v in record.fields if k == "data"), ""))


def shown(record: Record) -> str:
    """A record's fields as text, decoded; of typed text its length alone."""
    if record.type in TYPED:
        safe = [f"{k}={value(k, v)}" for k, v in record.fields if k != "data"]
        return " ".join([*safe, f"({typed_length(record)} bytes of typed text, not shown)"])
    parts = [record.words] if record.words else []
    for k, v in record.fields + record.said:
        is_hex = k in HEX or record.type == "EXECVE" and ARGUMENT.fullmatch(k)
        data = _bytes(v) if is_hex and v[:1] != '"' else None
        text = value(k, v) if data is None else _as_text(data) if k not in HEX else value(k, v)
        parts.append(f"{k}={v if text is None else text}")
    parts += [f"{k}={value(k, v) if k.lower() == 'data' else v}" for k, v in record.names.items()]
    return " ".join(parts)


ARGUMENT = re.compile(r"a(\d{1,9})(?:\[(\d{1,9})\]|(_len))?")


def command(records: list) -> tuple[str | None, list[str]]:
    """(the command that EXECVE records give, what of it is missing). A long argument is in pieces, over several records."""
    pieces, said = bounded.Table(MAX_ARGS), bounded.Table(MAX_ARGS)      # by the argument's number: its pieces, its length as the log says it
    count, over = None, 0
    for record in records:
        for name, raw in record.fields:
            if name == "argc" and (told := _number(raw)) is not None:
                count = told
                continue
            m = ARGUMENT.fullmatch(name)
            if m is None:
                continue
            number = int(m[1])
            if m[3]:
                said.put(number, _number(raw) or 0)
                continue
            if number in pieces or pieces.put(number, []):
                pieces[number].append((int(m[2] or 0), raw))
            else:
                over += 1
    if not pieces:
        return None, []
    missing, words, gaps = [], [], 0
    at = 0
    for number in sorted(pieces):
        if number != at:
            gaps += number - at
            words.append("[...]")
        at = number + 1
        parts = sorted(pieces[number], key=lambda p: p[0])
        raw = [p[1] for p in parts]
        quoted = raw[0][:1] == '"'
        if quoted:
            data = "".join(r.strip('"') for r in raw)
            length = len(data)
        else:
            whole = "".join(raw)
            length = len(whole)
            held = _bytes(whole)
            data = _as_text(held) if held is not None else whole
        if [p[0] for p in parts] != list(range(len(parts))) or number in said and length < said[number]:
            missing.append(f"argument {number} is not whole in the log")
            data += "[...]"
        words.append(data if data.endswith("[...]") else shlex.quote(data))
    if count is not None and count > at:
        gaps += count - at
        words.append("[...]")
    if over:
        missing.append(f"{over} argument(s) past the first {MAX_ARGS} are not shown")
    elif gaps:
        missing.append(f"{gaps} argument(s) are not in the log")
    return " ".join(words), missing[:5] + ([f"{len(missing) - 5} more such"] if len(missing) > 5 else [])


def kind(event: Event) -> str:
    types = {r.type for r in event.records}
    if "AVC" in types:          # SELinux's and AppArmor's both: what was refused, or only said
        avc = [r for r in event.records if r.type == "AVC"]
        if any(r.words.startswith("avc:") and " denied" in r.words or value("apparmor", dict(r.fields).get("apparmor", "")) == "DENIED" for r in avc):
            return "denied"
    for name, of in KINDS:
        if types.intersection(of):
            return name
    for begins, name in KIND_BEGINS:
        if any(t.startswith(begins) for t in types):
            return name
    return "other"


def _first(records: list, name: str, inside: bool = False) -> str | None:
    for record in records:
        for k, v in record.said if inside else record.fields:
            if k == name and (text := value(k, v)) is not None:
                return text
    return None


def _cut(text: str | None, what: str, notes: list) -> str | None:
    if text is not None and len(text) > MAX_TEXT:
        notes.append(f"{what} is cut here: {len(text)} characters, of which the first {MAX_TEXT} are shown")
        return text[:MAX_TEXT]
    return text


def row(event: Event) -> dict:
    """An event as a row."""
    records = event.records
    out = dict.fromkeys(COLUMNS)
    notes = list(event.notes)
    types = list(dict.fromkeys(r.type for r in records))
    call = [r for r in records if r.type == "SYSCALL"]
    first = call + [r for r in records if r.type != "SYSCALL"]
    names = {}
    for r in first:
        for k, v in r.names.items():
            names.setdefault(k, v)
    out.update(time=event.ns, serial=event.key[3], node=event.key[0], kind=kind(event), types=", ".join(types), records=len(records) + event.dropped,
               source=records[0].source, line=records[0].line)
    for name in IDS:
        got = _first(first, name)
        out["session" if name == "ses" else name] = "not set" if got in NOT_SET and name in ("auid", "ses") else got
    out["auid_name"] = None if out["auid"] == "not set" else names.get("AUID")
    out["uid_name"] = names.get("UID")
    result = _first(call, "success") or _first(first, "res") or _first(records, "res", True) or _first(records, "result", True)
    out["result"] = {"yes": "success", "no": "failed", "1": "success", "0": "failed"}.get(result, result)
    out["comm"], out["exe"] = _first(first, "comm") or _first(records, "comm", True), _first(first, "exe") or _first(records, "exe", True)
    out["tty"] = _first(first, "tty") or _first(records, "terminal", True) or _first(records, "tty", True)
    out["account"] = _first(records, "acct", True) or names.get("ID")
    sockets = [r for r in records if r.type == "SOCKADDR"]
    arch = _first(call, "arch")
    machine = ARCHES.get(arch or "")
    raw = next((v for r in sockets for k, v in r.fields if k == "saddr"), None)
    out["address"] = address(raw, machine == "s390x") if raw else _first(records, "addr", True) or _first(records, "hostname", True)
    executed = [r for r in records if r.type == "EXECVE"]
    text, missing = command(executed)
    if text is not None:
        out["command_from"] = "EXECVE"
        notes += missing
    elif (text := _first([r for r in records if r.type == "USER_CMD"], "cmd", True)) is not None:
        out["command_from"] = "USER_CMD"
    elif (text := _first([r for r in records if r.type == "PROCTITLE"], "proctitle")) is not None:
        out["command_from"] = "PROCTITLE"
    out["command"] = _cut(text, "command", notes)
    out["cwd"] = _first([r for r in records if r.type == "CWD"], "cwd") or _first(records, "cwd", True)
    paths = []
    for r in records:
        if r.type == "PATH" and (name := _first([r], "name")) is not None:
            what = _first([r], "nametype")
            paths.append(f"{name} ({what.lower()})" if what and what != "NORMAL" else name)
    if len(paths) > MAX_PATHS:
        notes.append(f"{len(paths)} paths, of which the first {MAX_PATHS} are shown")
    out["paths"] = _cut("; ".join(paths[:MAX_PATHS]) or None, "paths", notes)
    number = _first(call, "syscall")
    if number is not None:
        out["syscall"] = names.get("SYSCALL") or SYSCALLS.get(machine or "", {}).get(number) or f"{number} ({machine or arch or 'arch not known'})"
    out["exit"], out["key"] = _first(call, "exit"), _first(first, "key")
    typed = [r for r in records if r.type in TYPED]
    for r in typed[:5]:
        notes.append(f"{typed_length(r)} bytes of typed text are in this log, which can hold passwords: not shown; {r.source} line {r.line}")
    if len(typed) > 5:
        notes.append(f"{len(typed) - 5} more records of typed text, not shown")
    out["message"] = _cut(_message(records) or None, "message", notes)
    if event.dropped:
        notes.append(f"{event.dropped} more record(s) of this event are in the log, past the {MAX_RECORDS} records or {MAX_EVENT >> 20} MiB that are kept")
    out["note"] = "; ".join(notes) or None
    return out


TAKEN = {"SYSCALL": {"arch", "syscall", "success", "exit", "pid", "ppid", "auid", "uid", "euid", "ses", "tty", "comm", "exe", "key"},
         "EXECVE": None, "PROCTITLE": None, "CWD": {"cwd"}, "PATH": None, "SOCKADDR": None, "EOE": None}


def _message(records: list) -> str:
    """What the other columns do not have, so that no field is lost without a word; PATH's own fields are with --records."""
    out, size = [], 0
    for r in records:
        taken = TAKEN.get(r.type, {"pid", "uid", "auid", "ses"})
        if taken is None:
            continue
        if r.type in TYPED:
            text = shown(r)
        else:
            left = [f"{k}={text if (text := value(k, v)) is not None else v}" for k, v in r.fields if k not in taken]
            left += [f"{k}={text if (text := value(k, v)) is not None else v}" for k, v in r.said]
            text = " ".join(filter(None, [r.words, *left]))
        if text:
            out.append(f"{r.type}: {text}" if len(records) > 1 else text)
            size += len(text)
        if size > MAX_TEXT:
            break
    return " | ".join(out)


class Numbering:
    """One machine's serial numbers, in the order of the log: what is not there, and where they start again."""

    def __init__(self):
        self.low = self.high = None
        self.high_ns = 0
        self.before = None                  # (ns, source, line) of the record with the highest number
        self.gaps: deque = deque()          # [from, to, the record before, the one after], in order; all can still be filled

    def see(self, event: Event, known: bool) -> tuple[list, str | None]:
        """(gaps that are told now, a note for the event)."""
        serial, ns, first = event.key[3], event.ns, event.records[0]
        here = (ns, first.source, first.line)
        if self.high is None:
            self._start(serial, here)
            return [], None
        called = any(r.type == "SYSCALL" for r in event.records)
        if serial > self.high:
            note = None
            if ns + CLOCK < self.high_ns and not called:
                note = ("its time is earlier than that of records with lower numbers: the clock was set back, or the log was changed")
            if serial > self.high + 1:
                self.gaps.append([self.high + 1, serial - 1, self.before, here])
            self.high, self.before = serial, here
            self.high_ns = max(self.high_ns, ns) if called else ns
            told = []
            while self.gaps and (len(self.gaps) > MAX_GAPS or self.gaps[0][1] + LATE < serial):
                told.append(self.gaps.popleft())
            return told, note
        for i, gap in enumerate(self.gaps):
            if gap[0] <= serial <= gap[1]:
                del self.gaps[i]
                for j, part in enumerate(p for p in ([gap[0], serial - 1, gap[2], here], [serial + 1, gap[1], here, gap[3]]) if p[0] <= p[1]):
                    self.gaps.insert(i + j, part)
                return [], None
        if known:
            return [], None
        if self.low - WINDOW <= serial < self.low and ns < self.high_ns + CLOCK:
            if serial + 1 < self.low:
                self.gaps.appendleft([serial + 1, self.low - 1, here, here])
            self.low = serial
            return [], None
        told, high = list(self.gaps), self.high
        note = f"the serial numbers start again here, at {serial} after {high}, as they do when the machine starts"
        if ns + CLOCK < self.high_ns:
            note += "; its time is earlier than that of the records before it: the clock was set back, or the log was changed"
        self._start(serial, here)
        return told, note

    def _start(self, serial: int, here: tuple) -> None:
        self.low = self.high = serial
        self.high_ns, self.before = here[0], here
        self.gaps = deque()


class Reader:
    """The events of a machine's logs, the oldest file first, as they end. `told` has what an examiner must know of the whole."""

    def __init__(self, told: bounded.Notes):
        self.told = told
        self.open: OrderedDict[tuple, Event] = OrderedDict()
        self.held = 0
        self.seen: OrderedDict[tuple, int] = OrderedDict()
        self.numbering: dict[str | None, Numbering] = bounded.Table(MAX_NODES)
        self.counts: Counter = Counter()
        self.restarts = 0
        self._nodes_said = False

    def add(self, line: str, number: int, source: str):
        """Take a line: gives the Events and the gaps (lists) that it ends."""
        self.counts["lines"] += 1
        got = parse(line, number, source)
        if got is None:
            self.counts["not records"] += 1
            if self.counts["not records"] <= 5:
                self.told.append(f"{source} line {number}: no record of the audit log ({len(line)} characters)")
            return
        key, record = got
        event = self.open.get(key)
        single = 1 if record.type.startswith(("USER", "CRED_", "DAEMON_", "SERVICE_", "SYSTEM_", "ADD_", "DEL_", "GRP_", "ACCT_", "CRYPTO_")) else 0
        if event is not None and (event.single or single or record.type == "SYSCALL" and any(r.type == "SYSCALL" for r in event.records[:50])):
            yield from self._end(key)           # an event has one such record: another with the same key is another event
            event = None
        if event is None:
            event = self.open[key] = Event(key, single=bool(single))
        size = len(line) + FIELD_COST * (len(record.fields) + len(record.said) + len(record.names))
        if event.records and (len(event.records) + 1 > MAX_RECORDS or event.size + size > MAX_EVENT):
            event.dropped += 1
        else:
            event.records.append(record)
            event.size += size
            self.held += size
        while len(self.open) > WINDOW or self.held > MAX_HELD and len(self.open) > 1:
            yield from self._end(next(iter(self.open)))

    def finish(self):
        """Every event still open, then every gap."""
        while self.open:
            yield from self._end(next(iter(self.open)))
        for node, numbering in self.numbering.items():
            yield from ([*gap, node] for gap in numbering.gaps)
            numbering.gaps = deque()
        if self.counts["not records"] > 5:
            self.told.append(f"{self.counts['not records']} lines in all are no records of the audit log")

    def _end(self, key: tuple):
        event = self.open.pop(key)
        self.held -= event.size
        self.counts["events"] += 1
        mark = zlib.crc32(repr([(r.type, r.fields, r.said) for r in event.records]).encode("utf-8", "backslashreplace"))
        known = self.seen.get(key)
        if known is not None:
            self.counts["again"] += 1
            event.notes.append("the same event is in the logs more than once" if known == mark else
                               "another event has the same time and serial number, with other contents: a late record of it, two boots, or a changed log")
        self.seen[key] = mark
        self.seen.move_to_end(key)
        if len(self.seen) > MAX_SEEN:
            self.seen.popitem(last=False)
        if not event.records[0].type.startswith("DAEMON_"):     # auditd numbers its own from a random start
            numbering = self.numbering.get(key[0])
            if numbering is None and self.numbering.put(key[0], made := Numbering()):
                numbering = made
            if numbering is not None:
                told, note = numbering.see(event, known is not None)
                yield from ([*gap, key[0]] for gap in told)
                if note:
                    event.notes.append(note)
                    self.restarts += note.startswith("the serial numbers start")
            elif not self._nodes_said:
                self._nodes_said = True
                self.told.append(f"records of more than {MAX_NODES} machines: what is missing of the others was not looked for")
        yield event


def row_or_note(event: Event) -> dict:
    """The event's row; where it cannot be made, one that says so: one event must not hide those after it. The error's own words can
    hold what the log says, typed text too, and are not given."""
    try:
        return row(event)
    except Exception as exc:
        first = event.records[0]
        return dict.fromkeys(COLUMNS) | {"time": event.ns, "serial": event.key[3], "node": event.key[0], "kind": kind(event), "types": first.type,
                                         "records": len(event.records) + event.dropped, "source": first.source, "line": first.line,
                                         "note": f"this event could not be put together ({type(exc).__name__}): see its records"}


def gap_row(gap: list, at) -> dict:
    """A gap in the serial numbers, [from, to, the record before, the one after, the machine], as a row. `at` gives a time as text."""
    begin, end, before, after, node = gap
    out = dict.fromkeys(COLUMNS)
    count = end - begin + 1
    out.update(time=before[0], serial=begin, node=node, kind=LOST, records=0, source=after[1], line=after[2],
               message=f"{count} serial number(s) are not in the log: {begin} to {end}, between {at(before[0])} and {at(after[0])}" if count > 1 else
               f"serial number {begin} is not in the log, between {at(before[0])} and {at(after[0])}",
               note="why is not known from the log: the kernel can have dropped them, a rule can leave events out, or lines were removed")
    return out


def order(name: str) -> tuple:
    """The oldest log first: audit.log.4 before audit.log.1, audit.log last."""
    m = NAME.match(name)
    return (0, -int(m[2] or 0), name) if m else (1, 0, name)


def lines(chunks, name: str, told: list):
    """(number, line) of a log's bytes, decompressed by its name. `told` has why it is not whole."""
    held, number, size, over = bytearray(), 0, 0, False
    long = 0
    for data in _plain(chunks, name, told):
        size += len(data)
        if size > MAX_FILE:
            data = data[:len(data) - (size - MAX_FILE)]
        start = 0
        while (end := data.find(b"\n", start)) >= 0:
            number += 1
            held += data[start:min(end, start + MAX_LINE + 1)]
            start = end + 1
            if over or len(held) > MAX_LINE:
                long += 1
            if held:
                yield number, _as_text(bytes(held[:MAX_LINE]).rstrip(b"\r"))
            held, over = bytearray(), False
        rest = data[start:start + MAX_LINE + 1]
        if len(held) <= MAX_LINE:
            held += rest
        if len(held) > MAX_LINE:
            over = True
        if size >= MAX_FILE:
            told.append(f"only its first {MAX_FILE >> 30} GiB were read")
            held = bytearray()
            break
    if held:
        number += 1
        told.append(f"its last line, {number}, has no end: it was cut short, or was being written")
        yield number, _as_text(bytes(held[:MAX_LINE]))
    if long:
        told.append(f"{long} line(s) longer than {MAX_LINE >> 10} KiB were read only that far")


def _plain(chunks, name: str, told: list):
    """A log's bytes, decompressed."""
    suffix = name.lower().rsplit(".", 1)[-1]
    if suffix == "zst":
        held = bytearray()
        for chunk in chunks:
            held += chunk
            if len(held) > MAX_ZST:
                break
        most = len(held) > MAX_ZST
        if most:
            told.append(f"more than {MAX_ZST >> 20} MiB compressed: only so much was read")
            del held[MAX_ZST:]
        data, why = zstdframe.frames(held, MAX_ZST + 1)
        if why and not most:
            told.append(why.replace("of the message ", ""))
        if len(data) > MAX_ZST:
            most = True
            told.append(f"only its first {MAX_ZST >> 20} MiB were read, decompressed")
        del held
        yield data[:data.rfind(b"\n", 0, MAX_ZST) + 1] if most else data
        return
    if suffix not in ("gz", "xz"):
        yield from chunks
        return

    def new():
        return zlib.decompressobj(31) if suffix == "gz" else lzma.LZMADecompressor(lzma.FORMAT_XZ, memlimit=128 << 20)
    # In small pieces: the end of each member copies what is left of its piece, so the work on a file of many tiny members would
    # grow with the square of a piece. Members can also hold nothing at all, which no limit of what comes out would end.
    engine, members = None, 0
    for chunk in chunks:
        for at in range(0, len(chunk), STEP):
            piece = chunk[at:at + STEP]
            while piece:
                if engine is None:
                    if members and not (piece := piece.lstrip(b"\0")):     # zeros can stand after a member
                        break
                    if members == MAX_MEMBERS:
                        told.append(f"it is more than {MAX_MEMBERS} compressed pieces, and nothing after them was read")
                        return
                    engine, members = new(), members + 1
                try:
                    data = engine.decompress(piece, STEP << 4)
                    piece = engine.unconsumed_tail if suffix == "gz" else b""
                    while data:
                        yield data
                        data = b"" if suffix == "gz" or engine.eof or engine.needs_input else engine.decompress(b"", STEP << 4)
                except (zlib.error, lzma.LZMAError) as exc:
                    told.append(f"its compressed data is damaged, and nothing after that was read ({exc})")
                    return
                if engine.eof:
                    piece, engine = engine.unused_data, None
    if engine is not None:
        told.append("its compressed data ends early")
