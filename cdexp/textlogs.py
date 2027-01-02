"""Linux text logs: syslog-style files (auth.log, syslog, messages, secure, kern.log, mail.log, ...) and Apache's
access and error logs, one row per line, with each line's time in UTC.

A classic syslog line ("Oct  5 11:05:47 host program[pid]: message") has no year and no zone: it is the machine's
local time. The zone is the volume's (/etc/localtime, /etc/timezone; see timezone.unix). The year is worked out:

- At each rsyslog start line ("rsyslogd: [origin ...] start", written at every boot), a boot that wtmp records (with
  its full UTC time) on the same local day within 10 minutes gives the year. A file rsyslog does not announce itself
  in (auth.log) is anchored by any line within 2 minutes of a boot on the same day (systemd-logind's "New seat"
  comes a second after it). Anchors whose years would go back through the file are dropped. A file that was
  never rotated can span years (the OSDFCon 2019 webserver's runs from April 2016 to October 2019 with nothing
  between): the boots place each part.
- From an anchor, the year steps up where the dates go back (December to January) and, before the first anchor,
  down. With no anchor, the last line is in the year of the file's last-write time and the walk goes back from it.
  A gap of more than a year with no anchor cannot be seen: `year_from` says what each line's year rests on.

Apache's access log carries its own offset ([05/Oct/2019:13:17:48 +0200]) and is converted from it. Apache 2.4's
error log has the year but no zone ([Sat Oct 05 13:17:48.483527 2019]) and is converted with the volume's zone.
Lines in none of these forms are kept, with no time. A local time the clock passes twice (the hour summer time
ends) is read as the first, and a note says so.
"""

from __future__ import annotations

import datetime
import gzip
import io
import itertools
import re
from dataclasses import dataclass, field

from . import seeking, unixtext

MAX_FILE = 512 << 20           # bytes of a log (decompressed) read
MAX_LINE = 64 << 10            # characters of a line kept
MAX_LINES = 5_000_000
ANCHOR_WINDOW = 600            # seconds between an rsyslog start and a wtmp boot for the boot to give its year
NEAR_BOOT = 120                # seconds between another line and a boot (files rsyslog does not start in: auth.log)
MONTHS = {m: i for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov",
                                      "Dec"), 1)}
SYSLOG = re.compile(r"^(?P<mon>[A-Z][a-z]{2}) {1,2}(?P<day>\d{1,2}) (?P<h>\d\d):(?P<m>\d\d):(?P<s>\d\d)"
                    r"(?:\.(?P<frac>\d{1,6}))? (?P<host>\S+) (?P<rest>.*)$")
ISO = re.compile(r"^(?P<when>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:?\d\d)) (?P<host>\S+) "
                 r"(?P<rest>.*)$")
PROGRAM = re.compile(r"^(?P<prog>[^\s:\[]{1,64})(?:\[(?P<pid>\d{1,10})\])?: ?(?P<msg>.*)$")
ACCESS = re.compile(r'^(?P<addr>\S+) (?P<ident>\S+) (?P<user>\S+) \[(?P<when>\d\d/[A-Z][a-z]{2}/\d{4}:\d\d:\d\d:\d\d '
                    r'[+-]\d{4})\] "(?P<request>[^"]*)" (?P<status>\d{3}|-) (?P<size>\d+|-)'
                    r'(?: "(?P<referrer>[^"]*)" "(?P<agent>[^"]*)")?')
# the client Apache answered, in the brackets it writes before an error's own text (which a request can shape). IPv4
# only: Apache puts the port after a colon, which an IPv6 address does not end at
ERROR_CLIENT = re.compile(r"^(?:\[(?!client )[^\[\]]*\] )*\[client (?P<addr>\d{1,3}(?:\.\d{1,3}){3})(?::\d{1,5})?\]")
IPV6_RUN = re.compile(r"[0-9A-Fa-f:.]+")
ERROR = re.compile(r"^\[(?:[A-Z][a-z]{2}) (?P<mon>[A-Z][a-z]{2}) (?P<day>\d\d) (?P<h>\d\d):(?P<m>\d\d):(?P<s>\d\d)"
                   r"(?:\.(?P<frac>\d{1,6}))? (?P<year>\d{4})\] (?P<rest>.*)$")
# mIRC's logs (Windows): "Session Start: Fri Aug 20 10:45:34 2004" gives the date, in the writer's local clock; each
# line after it "[10:45] <nick> text" or "[10:45:12] * action" its time of day (mIRC's default stamp is [HH:MM])
MIRC_SESSION = re.compile(r"^Session (?P<what>Start|Close): (?:[A-Z][a-z]{2}) (?P<mon>[A-Z][a-z]{2}) (?P<day>\d{1,2}) "
                          r"(?P<h>\d\d):(?P<m>\d\d):(?P<s>\d\d) (?P<year>\d{4})$")
MIRC_LINE = re.compile(r"^\[(?P<h>\d\d):(?P<m>\d\d)(?::(?P<s>\d\d))?\] (?P<rest>.*)$")
MIRC_NICK = re.compile(r"^<[~&@%+]?(?P<nick>[^>\s]{1,64})> ")
MIRC_IDENT = re.compile(r"^Session Ident: (?P<ident>\S{1,200})")
MAX_MIRC_INI = 1 << 20          # bytes of a mirc.ini read
MAX_MIRC_VALUE = 500


def nicks_in_logs(ident: dict, folder: str, by_log: dict, alone: bool, most: int = 10) -> tuple[list[dict], int]:
    """The nicks speaking in an mIRC's logs that are likely its user's: ({"nick", "lines", "logs", "why"}, the
    surest first; how many more past `most`). mIRC never writes which nick is its user's, so each says why it is taken for one: it is mirc.ini's nick or
    alternate, one of those begins with it or it with one (five characters or more: mrevil and mrevilrulez), or it
    speaks in more than one log. `folder` is mirc.ini's: only the logs under it are its own, or where it is the
    volume's only mirc.ini (`alone`), all, said where one is elsewhere. A nick a log is named for is likely the other
    party of a query: said, and never left out, as anyone can name a file (the commit security review of e9726f68)."""
    counted: dict = {}
    for path, speakers in by_log.items():
        own = path.lower().startswith(folder.rstrip("/").lower() + "/")
        if not alone and not own:
            continue
        party = path.rsplit("/", 1)[-1].lower()
        for nick, lines in speakers.items():
            got = counted.setdefault(nick.lower(), [nick, 0, 0, False, 0])
            got[1] += lines
            got[2] += 1
            got[3] |= party.startswith(nick.lower() + ".")
            got[4] += not own
    said = [(ident.get(key), what) for key, what in (("nick", "nick"), ("alternate_nick", "alternate nick"))]
    found = []
    for plain, (nick, lines, logs, party, elsewhere) in counted.items():
        why = [f"mirc.ini's {what}" for name, what in said if name and name.lower() == plain]
        rank = 0 if why else 1
        if not why:
            why = [f"alike mirc.ini's {what} {name} (one begins with the other: an inference)" for name, what in said
                   if name and min(len(name), len(plain)) >= 5 and
                   (name.lower().startswith(plain) or plain.startswith(name.lower()))]
        rank = 2 if not why else rank
        if logs > 1:
            why.append(f"speaks in {logs} logs (an inference: two people can share channels)")
        if why and party:
            why.append("a log is named for it, as a query's is for its other party: it may be theirs")
        if why and elsewhere:
            why.append(f"{elsewhere} of its logs not under this mirc.ini's folder, taken as its own as the volume has no other")
        if why:
            found.append((rank, party, {"nick": nick, "lines": lines, "logs": logs, "why": "; ".join(why)}))
    # a file's name orders only nicks equally likely, so none it names is pushed past `most` by less likely ones (the
    # commit security review of 01ee9e8c)
    found.sort(key=lambda n: (n[0], n[1], -n[2]["lines"], n[2]["nick"]))
    return [n for _, _, n in found[:most]], len(found[most:])


def mirc_ini(text: str) -> dict:
    """The identity mIRC was set up with, from its mirc.ini: [mirc]'s full name (user), email, nick and alternate nick
    (anick), its server (host: "description SERVER:name:port GROUP:network"), [ident]'s userid, and [dirs]'s logdir;
    {} where none is set (the MCP server's round r1212: the agent rebuilt the nicknames from the logs' free text)."""
    section, found = None, {}
    wanted = {("mirc", "user"): "full_name", ("mirc", "email"): "email", ("mirc", "nick"): "nick",
              ("mirc", "anick"): "alternate_nick", ("mirc", "host"): "server_line", ("ident", "userid"): "ident_userid",
              ("dirs", "logdir"): "log_folder"}
    for line in unixtext.lines(text)[:100_000]:
        line = line.strip()
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().lower()[:64]
            continue
        key, sep, value = line.partition("=")
        name = wanted.get((section, key.strip().lower())) if sep else None
        if name and value.strip() and name not in found:
            found[name] = value.strip()[:MAX_MIRC_VALUE]
    if "server_line" in found:
        line = found["server_line"]
        before, _, after = line.partition("SERVER:")
        server, _, group = after.partition("GROUP:")
        if after:
            found["server"] = server.strip() or None
            found["network"] = group.strip() or None
            found["server_description"] = before.strip() or None
    return found
RSYSLOG_START = re.compile(r"rsyslogd(?:\[\d+\])?: \[origin software=\"rsyslogd\"[^\]]*\] start")


@dataclass
class Line:
    number: int
    text: str
    kind: str | None = None                 # syslog, iso, apache-access, apache-error, mirc, or None
    local: tuple | None = None              # (month, day, h, m, s, us) for syslog lines, before a year is known
    year: int | None = None
    time_ns: int | None = None              # UTC
    time_local: str | None = None
    year_from: str | None = None
    fields: dict = field(default_factory=dict)
    note: str | None = None
    continued_from: int | None = None       # a continuation: the number of the line whose time it takes


def decompress(data: bytes, name: str) -> bytes:
    if name.lower().endswith(".gz"):
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as fh:
            out = seeking.read_at_most(fh, MAX_FILE + 1)
        if len(out) > MAX_FILE:
            raise ValueError(f"more than {MAX_FILE} bytes uncompressed")
        return out
    return data[:MAX_FILE]


def _local_ns(year, month, day, h, m, s, us, zone, notes) -> tuple[int | None, str]:
    """A local wall time in `zone` (a ZoneInfo, or None) as (UTC ns or None, the local time as text)."""
    try:
        naive = datetime.datetime(year, month, day, h, m, s, us)
    except ValueError:
        return None, ""
    text = naive.isoformat()
    if zone is None:
        return None, text
    first, second = naive.replace(tzinfo=zone, fold=0), naive.replace(tzinfo=zone, fold=1)
    if first.utcoffset() != second.utcoffset():
        notes.add("a local time the clock passed twice (when summer time ended) is read as the first")
    try:                    # near year 1 or 9999 there is no UTC time (the commit review of 4c0134b7)
        utc = first.astimezone(datetime.timezone.utc)
        return int(utc.timestamp()) * 1_000_000_000 + utc.microsecond * 1000, text
    except (OverflowError, ValueError, OSError):
        return None, text


def address_matcher(value: str):
    """For text-logs --address: the address in its usual form, and a function of a line's remote host and its text that
    says how the line names it: "host" (as its remote host), "text" (only in its text) or None (it does not). An IP
    address is compared as a number, however either is written (::ffff:10.0.0.5 is 10.0.0.5, 2001:DB8:0::1 is
    2001:db8::1), a host name in any case; each whole: 10.0.0.5 is not in 10.0.0.50 or 110.0.0.5."""
    import ipaddress

    def usual(text):
        text = text.strip().strip("[]").lower()
        try:
            ip = ipaddress.ip_address(text)
        except ValueError:
            return text
        return str(getattr(ip, "ipv4_mapped", None) or ip)

    if not isinstance(value, str) or not value.strip() or len(value) > 255 or re.search(r"\s", value.strip()):
        raise ValueError("one IP address or host name")
    wanted = usual(value)
    named = re.compile(r"(?<![\w.-])" + re.escape(wanted) + r"(?![\w-]|\.\w)", re.IGNORECASE)
    try:
        is_ip = bool(ipaddress.ip_address(wanted.partition("%")[0]))
    except ValueError:
        is_ip = False
    bare = wanted.partition("%")[0]                 # an interface (fe80::1%eth0) is not part of the token below

    def spelled(text):
        """Whether an IPv6 form anywhere in the text is the address: each run of hex digits, colons and dots, as it
        is, without a word before it (src:2001:db8::1) and without a port after it ([client 2001:db8::1:4711])."""
        for run in IPV6_RUN.finditer(text):
            token = run.group().rstrip(".")
            if not 2 <= len(token) <= 80 or token.count(":") < 2:
                continue
            forms = [token.rstrip(":") if not token.endswith("::") else token]
            if run.start() and (text[run.start() - 1].isalnum() or text[run.start() - 1] == "_"):
                forms = [forms[0].partition(":")[2]]        # its first group is the end of a word
            elif not forms[0].startswith("::"):
                forms.append(forms[0].partition(":")[2])    # or a whole word of hex letters (face:2001:db8::1)
            for form in list(forms):
                head, _, port = form.rpartition(":")
                if port.isdecimal() and len(port) <= 5 and text[run.end():run.end() + 1] == "]":
                    forms.append(head)
            if any(usual(form) == bare for form in forms):
                return True
        return False

    def how(host, text):
        if host and usual(host) == wanted:
            return "host"
        if ":" not in wanted and named.search(text) or is_ip and spelled(text):
            return "text"
        return None
    return wanted, how


def parse(text: str, cut: list | None = None) -> list[Line]:
    """Each line, recognised by its form (no years or zones applied yet). What the limits left out is said in `cut`."""
    out = []
    before: dict = {}       # host -> the fields of its last line that was not a repeat count
    session = None          # mIRC: [date (y, m, d), the last line's time of day, the session's ident]
    raws = unixtext.lines(text)
    if cut is not None:
        if len(raws) > MAX_LINES:
            cut.append(f"{len(raws)} lines, of which the first {MAX_LINES} are read")
        if long := sum(len(raw) > MAX_LINE for raw in itertools.islice(raws, MAX_LINES)):
            cut.append(f"{long} line(s) longer than {MAX_LINE} characters, each read that far")
    for number, raw in enumerate(raws, 1):
        if number > MAX_LINES:
            break
        line = Line(number, raw[:MAX_LINE])
        if (found := MIRC_SESSION.match(line.text)) and found["mon"] in MONTHS:
            line.kind = "mirc"
            line.local = (MONTHS[found["mon"]], int(found["day"]), int(found["h"]), int(found["m"]), int(found["s"]), 0)
            line.year, line.year_from = int(found["year"]), "the line"
            line.fields = {"program": "mIRC", "message": line.text}
            if found["what"] == "Start":
                session = [(int(found["year"]), MONTHS[found["mon"]], int(found["day"])),
                           (int(found["h"]), int(found["m"]), int(found["s"])), None]
            else:
                session = None
            out.append(line)
            continue
        if session is not None and (found := MIRC_IDENT.match(line.text)):
            session[2] = found["ident"]
            line.kind, line.fields = "mirc", {"program": "mIRC", "host": session[2], "message": line.text}
            (year, month, day), (h, m, sec) = session[0], session[1]
            line.local, line.year, line.year_from = (month, day, h, m, sec, 0), year, "the session's start line"
            out.append(line)
            continue
        if session is not None and (found := MIRC_LINE.match(line.text)):
            h, m, sec = int(found["h"]), int(found["m"]), int(found["s"] or 0)
            if h < 24 and m < 60 and sec < 60:
                (year, month, day), last = session[0], session[1]
                if (h, m) < last[:2]:
                    try:        # the clock passed midnight within the session
                        nxt = datetime.date(year, month, day) + datetime.timedelta(days=1)
                        session[0] = (nxt.year, nxt.month, nxt.day)
                        year, month, day = session[0]
                    except (ValueError, OverflowError):
                        pass
                session[1] = (h, m, sec)
                line.kind = "mirc"
                line.local, line.year = (month, day, h, m, sec, 0), year
                line.year_from = "the session's start line" + ("" if found["s"] else "; to the minute (mIRC's stamp)")
                rest = found["rest"]
                nick = MIRC_NICK.match(rest)
                line.fields = {"program": "mIRC", "host": session[2], "message": rest,
                               "user": nick["nick"] if nick else None}
                out.append(line)
                continue
        found = SYSLOG.match(line.text)
        if found and found["mon"] in MONTHS:
            line.kind = "syslog"
            frac = found["frac"] or ""
            line.local = (MONTHS[found["mon"]], int(found["day"]), int(found["h"]), int(found["m"]), int(found["s"]),
                          int(frac.ljust(6, "0")) if frac else 0)
            line.fields = {"host": found["host"], **_program(found["rest"])}
            if line.fields.pop("repeats_line_before", False):
                last = before.get(found["host"])
                if last:        # what was repeated: that line's program and who it names
                    line.fields.update({k: last[k] for k in ("program", "pid", "address", "user") if last.get(k)})
                    line.fields["message"] += f" [the line before, of {found['host']}: {str(last.get('message'))[:300]}]"
                else:
                    line.fields["message"] += " [the line it repeats is not in this file]"
            else:
                if len(before) < 256 or found["host"] in before:
                    before[found["host"]] = line.fields
        elif found := ISO.match(line.text):
            line.kind = "iso"
            try:
                when = datetime.datetime.fromisoformat(found["when"].replace("Z", "+00:00")[:32])
                utc = when.astimezone(datetime.timezone.utc)
                line.time_ns = int(utc.timestamp()) * 1_000_000_000 + utc.microsecond * 1000
                line.time_local, line.year_from = found["when"], "the line (it has its own offset)"
            except (ValueError, OverflowError):   # year 1 or 9999 with an offset has no UTC time
                pass
            line.fields = {"host": found["host"], **_program(found["rest"])}
        elif found := ACCESS.match(line.text):
            line.kind = "apache-access"
            try:
                when = datetime.datetime.strptime(found["when"], "%d/%b/%Y:%H:%M:%S %z")
                line.time_ns = int(when.timestamp()) * 1_000_000_000
                line.time_local, line.year_from = found["when"], "the line (it has its own offset)"
            except (ValueError, OverflowError):   # year 1 or 9999 with an offset has no UTC time
                pass
            line.fields = {"address": found["addr"], "user": None if found["user"] == "-" else found["user"],
                           "request": found["request"], "status": found["status"], "size": found["size"],
                           "referrer": found["referrer"], "agent": found["agent"]}
        elif (found := ERROR.match(line.text)) and found["mon"] in MONTHS:
            line.kind = "apache-error"
            frac = found["frac"] or ""
            line.local = (MONTHS[found["mon"]], int(found["day"]), int(found["h"]), int(found["m"]), int(found["s"]),
                          int(frac.ljust(6, "0")) if frac else 0)
            line.year, line.year_from = int(found["year"]), "the line"
            line.fields = {"message": found["rest"]}
            client = ERROR_CLIENT.match(found["rest"])
            if client:
                line.fields["address"] = client["addr"]
        out.append(line)
    return out


LAST_REPEATED = re.compile(r"^last message repeated (?P<times>\d{1,9}) times?$")


def _program(rest: str) -> dict:
    found = PROGRAM.match(rest)
    if not found:
        again = LAST_REPEATED.match(rest.strip())
        if again:
            # sysklogd's (and BSD syslogd's) "last message repeated N times": N more of the line before it, of the
            # same host, which the line does not repeat (rsyslog's "message repeated N times: [MSG]" holds it).
            # parse() gives it that line's program, address and user (the adversarial review of 2026-11-12 had
            # it as not read)
            return {"message": rest, "repeated": int(again["times"]), "repeats_line_before": True}
        return {"message": rest}
    out = {"program": found["prog"], "pid": int(found["pid"]) if found["pid"] else None, "message": found["msg"]}
    out.update(message_fields(found["prog"], found["msg"]))
    return out


# The remote address and the user a login line names, by its exact form (OpenSSH's sshd, PAM, sudo); a line in no
# known form leaves them empty. "Server listening on ADDRESS" is the machine's own address, not a remote one.
REPEATED = re.compile(r"^message repeated (?P<times>\d{1,9}) times: \[ ?(?P<inner>.*)\]$")
SSHD = [re.compile(p) for p in (
    r"^(?:Accepted|Failed) \S+ for (?:invalid user |illegal user )?(?P<user>.+?) from (?P<addr>\S+) port \d+",
    r"^error: maximum authentication attempts exceeded for (?:invalid user )?(?P<user>.+?) from (?P<addr>\S+) "
    r"port \d+",
    r"^(?:Invalid|Illegal) user (?P<user>.*?) from (?P<addr>\S+?)(?: port \d+|$)",
    r"^(?:Connection (?:closed|reset) by|Received disconnect from|Disconnected from|Did not receive identification "
    r"string from|Unable to negotiate with|Timeout before authentication for) (?:(?:invalid |authenticating )?user "
    r"(?P<user>\S+) )?(?P<addr>\S+?):?(?: port \d+|: |$| \[preauth\])",
    r"^reverse mapping checking getaddrinfo for \S+ \[(?P<addr>[^\]]+)\]",
    r"session (?:opened|closed) for user (?P<user>\S+)",
    r"^Disconnecting: Too many authentication failures for (?:invalid user )?(?P<user>\S+)",
)]
PAM_HOST = re.compile(r"\brhost=(?P<addr>\S+)")
PAM_USER = re.compile(r"\buser=(?P<user>\S+)")
SUDO = re.compile(r"^\s*(?P<user>\S+) : (?:[^;]*; )*TTY=")
HOSTNAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}\.)+[A-Za-z0-9-]{1,63}$")


def _address(text: str | None) -> str | None:
    """An IP address (IPv4, IPv6, IPv6 with a zone) or a host name (sshd's UseDNS), else None."""
    import ipaddress

    if not text:
        return None
    text = text.strip("[]").rstrip(":")
    try:
        ipaddress.ip_address(text.split("%", 1)[0])
        return text
    except ValueError:
        return text if HOSTNAME.match(text) else None


def message_fields(program: str, message: str) -> dict:
    """{"address": the remote host, "user": the account} where a login line names them, else {}."""
    found = REPEATED.match(message)
    out: dict = {}
    if found:
        # rsyslog's "message repeated N times: [MSG]": N more of MSG after the line before it, written once (the MCP
        # server's round r1110b, item 4: auth.log's 450 Failed password lines against btmp's 1,298)
        message, out["repeated"] = found["inner"], int(found["times"])
    name = program.lower()
    if name.startswith("sshd"):
        for pattern in SSHD:
            match = pattern.search(message)
            if match:
                groups = match.groupdict()
                if groups.get("addr") is not None and _address(groups["addr"]):
                    out["address"] = _address(groups["addr"])
                if groups.get("user"):
                    out["user"] = groups["user"]
                break
    if "rhost=" in message:                     # pam_unix and its kind, from any program
        host = PAM_HOST.search(message)
        if host and _address(host["addr"]):
            out.setdefault("address", _address(host["addr"]))
        user = PAM_USER.search(message)
        if user:
            out.setdefault("user", user["user"])
    elif name == "sudo":
        user = SUDO.match(message)
        if user:
            out["user"] = user["user"]
    return out


def assign_years(lines: list[Line], boots_local: list[tuple[datetime.datetime, str]], mtime_local, notes: set,
                 mtime_basis: str = "the file's last-write time", created_local=None):
    """Give the syslog lines their years, from rsyslog starts matched to wtmp boots (local times), else from the
    file's last-write time (local; or UTC where the zone is not known, which `mtime_basis` then says)."""
    syslog = [ln for ln in lines if ln.kind == "syslog"]
    if not syslog:
        return
    by_day: dict = {}
    for boot, label in boots_local:
        by_day.setdefault((boot.month, boot.day), []).append((boot, label))

    def near(ln, window):
        month, day, h, m, s, _ = ln.local
        best = None
        for boot, label in by_day.get((month, day), ()):
            gap = abs((boot.hour * 3600 + boot.minute * 60 + boot.second) - (h * 3600 + m * 60 + s))
            if gap <= window and (best is None or gap < best[0]):
                best = (gap, boot.year, label)
        return best

    starts = [i for i, ln in enumerate(syslog) if RSYSLOG_START.search(ln.text)]
    candidates = {}
    for i in starts:
        if found := near(syslog[i], ANCHOR_WINDOW):
            candidates[i] = found
    if not candidates:                          # no rsyslog start: any line next to a boot
        for i, ln in enumerate(syslog):
            if (i == 0 or syslog[i - 1].local[:4] != ln.local[:4]) and (found := near(ln, NEAR_BOOT)):
                candidates[i] = found
    key = [(ln.local[0], ln.local[1], ln.local[2], ln.local[3], ln.local[4]) for ln in syslog]

    # the December-to-January turns after each line, in one pass from the end: a line's year to the file's last line
    # is then one addition (our commit security review: a walk per anchor was quadratic in a crafted file's lines)
    turns_after = [0] * len(syslog)
    for j in range(len(syslog) - 2, -1, -1):
        turns_after[j] = turns_after[j + 1] + (key[j + 1] < key[j] and (key[j][0] - key[j + 1][0]) >= 6)

    def last_line_year(i, year):
        """The year the file's last line comes to, counted forward from line i in `year`."""
        return year + turns_after[i]

    def agrees(i, year) -> bool:
        """Whether a boot's year fits the file's last write: its last line no later than it, nor a year before. A boot
        matches by month, day and time of day only, so a machine with boots on one date in two years matched the
        older one, and a file last written in 2019 was dated 2016 (the MCP server's round r1216)."""
        if mtime_local is None:
            return True
        end = last_line_year(i, year)
        month, day = key[-1][0], key[-1][1]
        try:
            last = datetime.datetime(end, month, day, key[-1][2], key[-1][3])
        except ValueError:
            return False
        stamp = mtime_local.replace(tzinfo=None)
        return stamp - datetime.timedelta(days=366) <= last <= stamp + datetime.timedelta(days=1)

    anchors, last_year = {}, None
    for i in sorted(candidates):                # years only go forward through a file
        _, year, label = candidates[i]
        if last_year is None or year >= last_year:
            anchors[i], last_year = (year, f"a boot wtmp records at {label}"), year
    # The last anchor sets the year of every line after it, the file's last line among them: dropped while that
    # does not fit the file's last write (earlier anchors place earlier parts of a file that spans years)
    rejected = 0
    placed = sorted(anchors)
    while placed and not agrees(placed[-1], anchors[placed[-1]][0]):
        del anchors[placed.pop()]
        rejected += 1
    if rejected:
        notes.add(f"{rejected} boot(s) in wtmp matching a line by date and time of day were not used for its year: "
                  f"the year they give does not fit the file's last-write time")
    years: list = [None] * len(syslog)
    basis: list = [None] * len(syslog)
    order = sorted(anchors)
    for n, start in enumerate(order):           # forward from each anchor, up to the next one
        year, why = anchors[start]
        end = order[n + 1] if n + 1 < len(order) else len(syslog)
        for i in range(start, end):
            if i > start and key[i] < key[i - 1] and (key[i - 1][0] - key[i][0]) >= 6:
                year += 1                       # December to January
            years[i], basis[i] = year, why
    first = order[0] if order else len(syslog)
    if first:                                   # before the first anchor (or with none): back from it, or the mtime
        if order:
            year, why = anchors[first]
            nxt = key[first]
        elif mtime_local is not None:
            year, why = mtime_local.year, mtime_basis
            last = key[-1]
            if (last[0], last[1]) > (mtime_local.month, mtime_local.day):
                year -= 1
            years[-1], basis[-1] = year, why
            nxt, first = last, len(syslog) - 1
        else:
            notes.add("no year could be worked out for lines with none: no boot to anchor them, no last-write time")
            return
        for i in range(first - 1, -1, -1):
            if key[i] > nxt and (key[i][0] - nxt[0]) >= 6:
                year -= 1                       # back across a January to December turn
            years[i], basis[i], nxt = year, why, key[i]
        if not order:
            notes.add("no rsyslog start line matched a boot in wtmp: years are counted back from the file's "
                      "last-write time, and a gap of more than a year in the file cannot be seen")
    flagged = 0
    for ln, year, why in zip(syslog, years, basis):
        ln.year, ln.year_from = year, why
        # A year from the file's last write, on a day wtmp records boots in other years only: flagged, not changed
        # (the MCP server's round r1219: the webserver's mail.log "Apr 16" lines took 2019 from a last write of
        # 2019-10-05, while wtmp's only boots on 04-16 are in 2016; wtmp is rotated, so a boot in 2019 may be gone)
        if why == mtime_basis and year is not None:
            others = sorted({boot.year for boot, _ in by_day.get((ln.local[0], ln.local[1]), ()) if boot.year != year})
            mine = any(boot.year == year for boot, _ in by_day.get((ln.local[0], ln.local[1]), ()))
            if others and not mine:
                said = (f"year {year} from {mtime_basis}, but wtmp records boots on this day only in "
                        f"{', '.join(map(str, others[:4]))}: it may be "
                        + (f"{others[-1]}" if len(others) == 1 else "one of those") + " (wtmp is rotated, so a boot in "
                        f"{year} may be gone from it)")
                ln.note = f"{ln.note}; {said}" if ln.note else said
                flagged += 1
    if flagged:
        notes.add("some lines took their year from a file's last write on a day wtmp records boots in another year "
                  "only: each one's note says which year it may be instead (flagged, not changed)")
    # A file made in an earlier year than the one its lines were counted back to: any year from its making to its last
    # write fits them, as a gap of more than a year is not seen; a line on the very day it was made most likely is
    # that year (the MCP server's round r1221: the webserver's mail.err, made 2016-04-16, its first "Apr 16" lines
    # read 2019 from a last write in 2019). Said in year_from, as low confidence; the year itself is not changed
    low = 0
    if created_local is not None:
        made = created_local.year
        for ln in syslog:
            if ln.year_from != mtime_basis or ln.year is None or made >= ln.year:
                continue
            said = (f"low confidence: the file was made {created_local:%Y-%m-%d}, so any year from {made} to "
                    f"{ln.year} fits a line counted back from its last write")
            if (ln.local[0], ln.local[1]) == (created_local.month, created_local.day):
                said += f"; this line is on the day it was made, so most likely {made}"
            ln.year_from = f"{ln.year_from}; {said}"
            low += 1
        if low:
            notes.add(f"{low} line(s) took their year from their file's last write though the file was made in an "
                      f"earlier year: their year_from says so (low confidence), and names the year of making for "
                      f"lines on the day the file was made")


def resolve(lines: list[Line], zone, notes: set) -> None:
    """Local times with their years, to UTC with the volume's zone."""
    for ln in lines:
        if ln.local is None or ln.year is None or (ln.kind == "mirc" and zone is None):
            continue            # mIRC's with no Linux zone: the volume's zone of record (ops.run_text_logs)
        month, day, h, m, s, us = ln.local
        ln.time_ns, ln.time_local = _local_ns(ln.year, month, day, h, m, s, us, zone, notes)
        if ln.time_ns is None and zone is None:
            notes.add("the volume's time zone is not known: times are left local (time_local), with no UTC time")
