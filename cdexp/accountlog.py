"""The lines of auth.log and secure (rotated and compressed ones too) that record changes to Linux accounts and
groups, linked to the accounts of /etc/passwd and group and to what differs from their backup copies.

Only the account tools' own lines (useradd, usermod, userdel, groupadd, groupmod, groupdel, passwd, chpasswd, chage,
gpasswd, chfn, chsh, newusers) and sudo's lines that run one of them are read for an event. **No line is shown as
written**: each event is put together from the names, ids, home and shell the line's known form holds, so a hash on a
command line (useradd -p) is never repeated. A line can be forged (any program can write any tag: logger -t useradd),
removed or rotated away: a match is a link, not proof.

Read from the evidence as files; nothing here writes.
"""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import re
import zoneinfo

from . import bounded, files, linuxlogs, seeking, textlogs, timezone
from .account import NOT_READ
from .unread import unanswered

LOG_NAME = re.compile(r"(?i)^(?:auth\.log|secure)(?:[.-]\d{1,8})?(?:\.(?:gz|bz2|xz|zst|lz4|zip))?$")
MAX_LOG_FILES = 100
MAX_LOG_BYTES = 256 << 20       # decompressed, over all the files (one file: at most half)
MAX_WTMP_FILES = 50
MAX_WTMP_BYTES = 256 << 20      # decompressed, over all of them
MAX_EVENTS = 100_000
MAX_PER_NAME = 50               # lines linked to one account or group
MAX_LOG_ONLY = 200              # names the logs hold that passwd and group do not
NEAR_WRITE = 60                 # seconds between a line and a file's last write to be called near it
MAX_VALUE = 200
TOOLS = ("useradd", "usermod", "userdel", "groupadd", "groupmod", "groupdel", "passwd", "chpasswd", "chage",
         "gpasswd", "chfn", "chsh", "newusers")

_Q = r"[`'](?P<{}>[^`']{{1,64}})'"                     # 'name', and shadow-utils' older `name'
_U, _G = _Q.format("user"), _Q.format("group")
_PATTERNS = {
    "useradd": [("account created", r"new user: name=(?P<user>[^,]{1,64}), UID=(?P<uid>\d{1,10}), "
                                    r"GID=(?P<gid>\d{1,10}), home=(?P<home>[^,]*), shell=(?P<shell>[^,]*)"),
                ("group created", r"new group: name=(?P<group>[^,]{1,64}), GID=(?P<gid>\d{1,10})"),
                ("added to group", rf"add {_U} to (?:shadow )?group {_G}")],
    "usermod": [("added to group", rf"add {_U} to (?:shadow )?group {_G}"),
                ("removed from group", rf"delete {_U} from (?:shadow )?group {_G}"),
                ("password locked", rf"lock user {_U} password"),
                ("password unlocked", rf"unlock user {_U} password"),
                ("account renamed", rf"change user name {_U} to [`'](?P<new>[^`']{{1,64}})'"),
                ("account changed", rf"change user {_U} (?P<what>password|shell|home|UID|GID|expiration|inactive)")],
    "userdel": [("account deleted", rf"delete user {_U}"),
                ("removed from group", rf"delete {_U} from (?:shadow )?group {_G}"),
                ("group deleted", rf"removed (?:shadow )?group {_G} owned by")],
    "groupadd": [("group created", r"(?:new group: |group added to /etc/g(?:roup|shadow): )name=(?P<group>[^,]{1,64})"
                                   r"(?:, GID=(?P<gid>\d{1,10}))?")],
    "groupdel": [("group deleted", rf"(?:group {_G} removed|removed (?:shadow )?group {_G.replace('group>', 'group2>')})")],
    "groupmod": [("group changed", r"group changed in /etc/g(?:roup|shadow) \(group (?P<group>[^/,)]{1,64})")],
    "passwd": [("password changed", r"password changed for (?P<user>\S{1,64})$")],
    "chpasswd": [("password changed", r"password changed for (?P<user>\S{1,64})$")],
    "newusers": [("password changed", r"password changed for (?P<user>\S{1,64})$")],
    "chage": [("password ageing changed", rf"changed password expiry for (?P<user>\S{{1,64}})")],
    "gpasswd": [("added to group", r"user (?P<user>\S{1,64}) added by \S+ to group (?P<group>\S{1,64})"),
                ("removed from group", r"user (?P<user>\S{1,64}) removed by \S+ from group (?P<group>\S{1,64})"),
                ("group members set", r"(?:members|administrators) of group (?P<group>\S{1,64}) set by \S+ to "
                                      r"(?P<members>\S{0,4096})")],
    "chfn": [("account information changed", rf"changed user {_U} information")],
    "chsh": [("account changed", rf"changed user {_U} shell to [`'](?P<shell>[^`']{{0,200}})'")],
}
PATTERNS = {tool: [(action, re.compile(p)) for action, p in found] for tool, found in _PATTERNS.items()}
# sudo's own line: who ran which of the tools, and with what, of which only the names are looked for
SUDO = re.compile(r"^\s*(?P<by>\S{1,64}) : (?P<refused>(?:[^;=]* ; )?)(?:[A-Z]+=[^;]* ; )*?"
                  r"COMMAND=(?:\S*/)?(?P<tool>" + "|".join(TOOLS) + r")(?:\s+(?P<args>.*))?$")


NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}\$?$")


def event(program: str, message: str) -> dict | None:
    """What an account tool's line (or sudo's, running one) records: {"action", "users", "groups", ...} from the
    names, ids, home and shell of its known form, never the line itself. None for any other line."""
    program = program.lower().partition("(")[0]          # "passwd(pam_unix)", as older PAM names itself
    if program == "sudo":
        found = SUDO.match(message)
        if not found:
            return None
        # the words shaped as names (no option, path, number or hash): a link is made only where one is a name an
        # account or group has, and a command line never names a new one
        named = [w for w in (found["args"] or "").split()[:64] if NAME.match(w)]
        refused = "refused or failed: " if found["refused"].strip() else ""
        tool = found["tool"]
        return {"action": f"{refused}sudo ran {tool}", "by": _clean(found["by"]), "command": True,
                "users": [] if tool.startswith("group") else named,
                "groups": named if tool.startswith("group") or tool == "gpasswd" else []}
    patterns = PATTERNS.get(program)
    if patterns is None:
        return None
    if message.startswith("pam_"):                       # "pam_unix(passwd:chauthtok): password changed for x"
        if not message.startswith("pam_unix("):
            return None                                  # pam_smbpass and the like: another password store
        message = message.partition(": ")[2]
    for action, pattern in patterns:
        found = pattern.search(message)
        if not found or found.start() != 0:
            continue
        got = {k: v for k, v in found.groupdict().items() if v is not None}
        if "group2" in got:
            got["group"] = got.pop("group2")
        out = {"action": action, "users": [got["user"]] if "user" in got else [],
               "groups": [got["group"]] if "group" in got else []}
        if "new" in got:
            out["users"].append(got["new"])
        if "members" in got:
            out["users"] = [m for m in got["members"].split(",") if 0 < len(m) <= 64][:1000]
        if "what" in got:
            out["action"] = f"{got['what']} changed"
        for key in ("uid", "gid"):
            if key in got:
                out[key] = int(got[key])
        for key in ("home", "shell"):
            if key in got:
                out[key] = _clean(got[key])
        return out
    return None


def _clean(text: str) -> str:
    return "".join(c if c.isprintable() else "?" for c in text[:MAX_VALUE])


class _Counted:
    """A decompressing reader that counts what it gave, so a log that fails part way is charged for it."""

    def __init__(self, fh):
        self.fh, self.given = fh, 0

    def read(self, n):
        piece = self.fh.read(n)
        self.given += len(piece)
        return piece


def _decompress(data: bytes, name: str, limit: int, spent: list) -> bytes:
    """`data` decompressed, at most `limit` bytes: no more than that is ever made. spent[0] gets the bytes made (or
    read), whether or not it succeeds."""
    low = name.lower()
    spent[0] = len(data)
    opener = {".gz": lambda b: gzip.GzipFile(fileobj=b), ".bz2": bz2.BZ2File, ".xz": lzma.LZMAFile}.get(
        low[low.rfind("."):])
    if opener is not None:
        with opener(io.BytesIO(data)) as fh:
            counted = _Counted(fh)
            try:
                out = seeking.read_at_most(counted, limit + 1)
            finally:
                spent[0] = max(spent[0], counted.given)
    elif low.endswith((".zst", ".lz4", ".zip")):
        raise ValueError("this compression is not read here (export it and read it with its own tool)")
    else:
        out = data
    if len(out) > limit:
        raise ValueError(f"more than {limit} bytes uncompressed")
    return out


def boots_local(volume, disk, index, zone, notes: list | None = None) -> list:
    """wtmp's boots as (local time, their UTC time as text): what gives a syslog line its year. At most
    MAX_WTMP_FILES files and MAX_WTMP_BYTES of them, the last written first; `notes` gets what was left out."""
    rows = [r for r in index.children("/var/log", include_deleted=False)
            if r["kind"] == "file" and r["name"].lower().startswith("wtmp")]
    rows.sort(key=lambda r: (r["mtime"] or 0, r["path"]), reverse=True)
    left = MAX_WTMP_BYTES
    boots, skipped = [], max(0, len(rows) - MAX_WTMP_FILES)
    for row in rows[:MAX_WTMP_FILES]:
        if (row["size"] or 0) > min(left, linuxlogs.MAX_LOGIN_FILE):
            skipped += 1
            continue
        spent = [0]
        try:
            data = _decompress(b"".join(files.stream(volume, disk, row)), row["name"],
                               min(left, linuxlogs.MAX_LOGIN_FILE), spent)
            for rec in linuxlogs.read("utmp", data, []):
                if rec.type == "BOOT_TIME" and rec.time_ns is not None and zone is not None:
                    at, _why = bounded.local_time(rec.time_ns, zone)    # None: a 64-bit time past year 9999
                    label = _utc(rec.time_ns)
                    if at is not None and label is not None:
                        boots.append((at.replace(tzinfo=None), label))
        except Exception as exc:       # noqa: BLE001 - a damaged wtmp gives no years; the logs are read without
            if not unanswered(exc):
                skipped += 1
            elif notes is not None:
                notes.append(f"{row['path']}: {NOT_READ}: its boots date no syslog line here, so a line's year may rest on "
                             f"less than the volume has (year_from says on what)")
        left = max(0, left - spent[0])
    if skipped and notes is not None:
        notes.append(f"{skipped} wtmp file(s) not read for the boot times that date syslog lines (damaged, or past "
                     f"{MAX_WTMP_FILES} files or {MAX_WTMP_BYTES >> 20} MiB in all)")
    return boots


def _utc(ns: int | None) -> str | None:
    if ns is None:
        return None
    try:
        return bounded.utc(ns / 1e9).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def read(volume, disk, index, notes: list[str]) -> dict:
    """{"files": [{path, lines, events, first, last}], "events": [...], "first": ns or None} from every auth.log and
    secure in /var/log."""
    rows = [r for r in index.children("/var/log", include_deleted=False)
            if r["kind"] == "file" and LOG_NAME.match(r["name"])]
    out = {"files": [], "events": [], "first": None, "last": None}
    if not rows:
        notes.append("no auth.log or secure in /var/log: account changes are not looked for in logs (systemd's "
                     "journal, where the machine logs there only, is not read here: cdexp systemd-journal)")
        return out
    rows.sort(key=lambda r: (r["mtime"] or 0, r["path"]), reverse=True)     # the newest first, should a cap cut
    if len(rows) > MAX_LOG_FILES:
        notes.append(f"{len(rows)} authentication logs: the {MAX_LOG_FILES} last written are read")
        rows = rows[:MAX_LOG_FILES]
    try:
        finding = timezone.unix(volume, disk, index)
        zone = zoneinfo.ZoneInfo(finding["name"]) if finding and finding.get("name") else None
    except Exception:           # noqa: BLE001 - no zone: local times only, said below
        zone = None
    boots = boots_local(volume, disk, index, zone, notes)
    events = bounded.Capped(MAX_EVENTS)
    left = MAX_LOG_BYTES
    for row in rows:
        path = row["path"]
        limit = min(left, MAX_LOG_BYTES // 2)       # one crafted file cannot use up what the others need
        spent = [0]
        try:        # everything that depends on the file's bytes and times: one damaged log must not end the others
            if (row["size"] or 0) > limit:
                raise ValueError(f"more than {limit} bytes of logs")
            data = _decompress(b"".join(files.stream(volume, disk, row)), row["name"], limit, spent)
            cut: list[str] = []
            _read_one(out, events, row, data, zone, boots, cut)
            if cut:
                notes.append(f"{path}: not read in full: {'; '.join(cut)}")
        except Exception as exc:        # noqa: BLE001
            notes.append(f"{path}: not read in full: {type(exc).__name__}: {str(exc)[:200]}")
        finally:
            left = max(0, left - spent[0])
    if events.dropped:
        notes.append(f"more than {MAX_EVENTS} account lines in the logs: {events.dropped} not linked")
    if zone is None:
        notes.append("the volume's time zone is not known: the log lines have local times (time_local) only, and are "
                     "not placed against a file's write")
    out["files"].sort(key=lambda f: f["path"])
    out["events"] = sorted(events, key=lambda e: (e["time_ns"] is None, e["time_ns"] or 0, e["file"], e["line"]))
    return out


def _read_one(out: dict, events, row, data: bytes, zone, boots: list, cut: list) -> None:
    """One log's account lines into `events`, and the file and its first and last times into `out`."""
    path = row["path"]
    lines = textlogs.parse(data.decode("utf-8", "replace"), cut)
    said: set = set()

    def local_of(ns):
        at = bounded.local_time(ns, zone)[0] if ns is not None else None
        return at.replace(tzinfo=None) if at is not None else None

    textlogs.assign_years(lines, boots, local_of(row["mtime"]), said, created_local=local_of(row["btime"]))
    textlogs.resolve(lines, zone, said)
    times = [ln.time_ns for ln in lines if ln.time_ns is not None]
    count = 0
    for ln in lines:
        f = ln.fields or {}
        found = event(f.get("program") or "", f.get("message") or "")
        if found is None:
            continue
        count += 1
        events.add({"file": path, "line": ln.number, "time": _utc(ln.time_ns), "time_local": ln.time_local,
                    "time_ns": ln.time_ns, "year_from": ln.year_from, "program": f["program"], **found})
    out["files"].append({"path": path, "lines": len(lines), "events": count,
                         "first": _utc(min(times)) if times else None,
                         "last": _utc(max(times)) if times else None})
    if times:
        out["first"] = min(times) if out["first"] is None else min(out["first"], min(times))
        out["last"] = max(times) if out["last"] is None else max(out["last"], max(times))


def _shown(event_: dict, basis: list[str]) -> dict:
    out = {k: event_[k] for k in ("file", "line", "time", "time_local", "year_from", "program", "action")}
    out.update({k: event_[k] for k in ("uid", "gid", "home", "shell", "by", "groups") if event_.get(k) not in (None, [])})
    out["basis"] = "; ".join(basis)
    return out


def _near(event_: dict, writes: list[tuple[str, int | None]]) -> list[str]:
    out = []
    for path, ns in writes:
        if ns is not None and event_["time_ns"] is not None and abs(event_["time_ns"] - ns) <= NEAR_WRITE * 10**9:
            out.append(f"{abs(event_['time_ns'] - ns) // 10**9} s from the last write of {path}")
    return out


def _keep(found: list[dict]) -> tuple[list[dict], int]:
    """At most MAX_PER_NAME, the oldest (the creation) and the newest kept; and how many were left out."""
    if len(found) <= MAX_PER_NAME:
        return found, 0
    head = MAX_PER_NAME // 2
    return found[:head] + found[len(found) - (MAX_PER_NAME - head):], len(found) - MAX_PER_NAME


def link(finding: dict, volume, disk, index) -> None:
    """Put on each account of a Linux `accounts` finding (and each removed account and changed group of its backup
    comparison) its `log_lines`, and on the finding `account_logs`: the files read, how far back they go and the
    names they hold that passwd and group do not."""
    notes: list[str] = []
    logs = read(volume, disk, index, notes)

    def written(path):
        row = index.lookup(path)
        return (path, row["mtime"]) if row is not None and row["kind"] == "file" else (path, None)

    user_files = [written("/etc/passwd"), written("/etc/shadow")]
    group_files = [written("/etc/group"), written("/etc/gshadow")]
    by_user: dict = {}
    by_group: dict = {}
    by_uid: dict = {}
    # accounts and groups apart: "useradd -G sudo php" names the group sudo, no account of that name
    accounts = {u["name"] for u in finding["users"]} | \
        {u["name"] for u in (finding.get("backup") or {}).get("removed") or ()}
    group_names = {g["name"] for g in finding["groups"]}
    for e in logs["events"]:
        if e.get("command"):        # a command line's words: linked to names that exist, never listed as gone
            e["users"] = [n for n in e["users"] if n in accounts]
            e["groups"] = [n for n in e["groups"] if n in group_names]
        for name in dict.fromkeys(e["users"]):
            by_user.setdefault(name, []).append(e)
        for name in dict.fromkeys(e["groups"]):
            by_group.setdefault(name, []).append(e)
        if e["action"] == "account created":
            by_uid.setdefault(e["uid"], []).append(e)
    first = logs["first"]
    first_day = (_utc(first) or "")[:10] or None

    def of_user(name, uid, changed_day):
        found = []
        for e in by_user.get(name, ()):
            basis = ["user name"]
            if e["action"] == "account created" and uid is not None:
                basis.append("the same uid" if e["uid"] == uid else
                             f"the line's uid {e['uid']} is not this account's {uid}: an earlier account of the name, "
                             f"a uid changed since, or a forged line")
            if changed_day and e["action"] == "password changed" and (e["time"] or "")[:10] == changed_day:
                basis.append("on the day (UTC) shadow gives for the last password change")
            found.append(_shown(e, basis + _near(e, user_files)))
        for e in by_uid.get(uid, ()) if uid is not None else ():
            if name not in e["users"]:
                found.append(_shown(e, [f"uid only: the line names {_clean(e['users'][0])}, not this name (renamed, or "
                                        f"an earlier account of the uid)"] + _near(e, user_files)))
        return sorted(found, key=lambda x: (x["time"] is None, x["time"] or "", x["file"], x["line"]))

    def put(target, found):
        target["log_lines"], left = _keep(found)
        if left:
            target["log_lines_left_out"] = left

    no_creation = []
    for user in finding["users"]:
        password = user.get("password") or {}
        changed_day = password.get("last_change")
        found = of_user(user["name"], user["uid"], changed_day)
        put(user, found)
        if not any(x["action"] == "account created" for x in found):
            no_creation.append(user["name"])
        if changed_day and first_day and changed_day < first_day:
            user["log_note"] = (f"the password was last changed {changed_day}, before the logs begin ({first_day}): "
                                f"no line of that change can be in them")
    backup = finding.get("backup") or {}
    for removed in backup.get("removed") or ():
        put(removed, of_user(removed["name"], removed["uid"], None))
    for change in backup.get("group_changes") or ():
        moved = set(change.get("joined") or ()) | set(change.get("left") or ())
        found = []
        for e in by_group.get(change["group"], ()):
            who = sorted(moved & set(e["users"]))
            found.append(_shown(e, ["group name"] + ([f"member {', '.join(who)}"] if who else []) +
                                _near(e, group_files)))
        put(change, found)

    users = {u["name"] for u in finding["users"]}
    groups = {g["name"] for g in finding["groups"]}
    absent = [("account", n, found) for n, found in by_user.items() if n not in users]
    absent += [("group", n, found) for n, found in by_group.items() if n not in groups and n not in by_user]
    log_only = []
    latest = sorted(absent, key=lambda a: (a[2][-1]["time_ns"] or 0, a[1]), reverse=True)
    for kind, name, found in latest[:MAX_LOG_ONLY]:     # what is past it is said below
        lines, left = _keep([_shown(e, [f"{kind} name"]) for e in found])
        log_only.append({"kind": kind, "name": _clean(name), "log_lines": lines,
                         **({"log_lines_left_out": left} if left else {})})
    if len(absent) > len(log_only):
        notes.append(f"{len(absent)} names in the log lines are in neither passwd nor group: {len(log_only)} listed, "
                     f"the last logged first")
    begins = None
    if _utc(first) and _utc(logs["last"]):
        begins = (f"the logs read go from {_utc(first)} to {_utc(logs['last'])}: a change before that is not in them "
                  f"(rotated away, or never logged)")
        written_backup = backup.get("passwd_backup_written")
        if written_backup and written_backup < _utc(first):
            begins += f"; the logs do not go back to the change passwd- was written before ({written_backup})"
        notes.append(begins)
    if logs["files"]:
        notes.append("log_lines: the account tools' lines naming the account or group, and why each is linked "
                     "(basis). A line can be forged (logger can write any tag), removed or rotated away, and a name "
                     "or uid can be used again: a link, not proof. No line is quoted, so no password or hash is")
    finding["account_logs"] = {"files": logs["files"], "first": _utc(first), "last": _utc(logs["last"]),
                               "log_only": log_only, "without_creation_line": no_creation, "notes": notes}
