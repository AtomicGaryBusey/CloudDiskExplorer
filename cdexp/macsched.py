"""macOS's scheduled jobs: cron, at and periodic, for `persistence` on a Mac.

What macOS runs them from, as the macOS 27.0.1 VM's own programs name it:
- cron (/usr/sbin/cron, launchd job com.vix.cron): /etc/crontab, whose lines carry a USER field, and each user's
  crontab in /usr/lib/cron/tabs, a link to /private/var/at/tabs, named for the user. The binary names no cron.d.
  launchd starts cron when /etc/crontab exists or a crontab is put in tabs (KeepAlive PathState, QueueDirectories).
- at (/usr/bin/at, /usr/libexec/atrun, launchd job com.apple.atrun): queued jobs in /usr/lib/cron/jobs. Each file is
  named "%c%5lx%8lx": the queue letter, the job number and the time to run in minutes since 1970, in hex; it begins
  "#!/bin/sh" and "# atrun uid=N gid=N". com.apple.atrun's own plist disables it, so a queued job runs only where
  launchd's override enables it.
- periodic (/usr/sbin/periodic, on older macOS; not on the macOS 27 VM): the scripts in
  /etc/periodic/daily, weekly and monthly, and in the folders periodic.conf's local_periodic names
  (/usr/local/etc/periodic by default); /etc/periodic.conf and periodic.conf.local change its settings.

Who may use cron and at (crontab(1) and at(1) on the VM): with /usr/lib/cron/cron.allow (at.allow) only the users it
lists; without it, every user cron.deny (at.deny) does not list; with neither, at allows only root and cron is
"site-dependent". A user is listed only by a line holding the name alone. macOS ships cron.deny naming Guest and an
empty at.deny (the VM, and a macOS 27.2.1 Mac), so every user but Guest may use cron, and every user at.

cron and at were checked on a real Mac running macOS 27.2.1 (2026-11-23, tools/mac-cron-collector: a test crontab
and two at jobs, copied as root): the jobs read from the tab file are those `crontab -l` lists (it leaves out the
file's three-line header, which is comments), and each at job's number, queue, run time (minutes since 1970, UTC)
and user are those `atq` gives, its file what `at -c` prints, its command after the environment at saves. periodic
is not checked: macOS 27 has none.

What Apple's cron and at source says is beside the jobs (research log 103) was checked on the same Mac the same day,
with the rebuilt collector: the tab header (`-` for a crontab piped in, its time within two minutes of the file's
mtime), at's `# mail` login, the batch queue b, the execute bit of jobs not yet started, and `.SEQ` (the last job
number atq lists). Background Task Management's cron switch is not in `sfltool dumpbtm`'s listing; it is
`BTMSubsystemCron` in the enablementStatus of uid -2's BackgroundItems-v18 store's userSettings (true with
Legacy Background Tasks on, false with it off: both seen on that Mac).
"""

from __future__ import annotations

import datetime
import posixpath
import re

from . import files, linuxpersist as L, persistence as P

CRONTAB = "/private/etc/crontab"
TABS = "/private/var/at/tabs"
JOBS = "/private/var/at/jobs"
SPOOL = "/private/var/at/spool"     # at's job output, kept while the job runs and until it is mailed
TAB_TMP = "/private/var/at/tmp"     # crontab writes a new tab here (tmp.PID) and then moves it into tabs
AT_SEQ = "/private/var/at/jobs/.SEQ"
PERIODS = ("daily", "weekly", "monthly")
PERIODIC = "/private/etc/periodic"
PERIODIC_CONF = ("/private/etc/defaults/periodic.conf", "/private/etc/periodic.conf",
                 "/private/etc/periodic.conf.local")
LOCAL_PERIODIC = "/usr/local/etc/periodic"
ATRUN = "/System/Library/LaunchDaemons/com.apple.atrun.plist"
ACCESS = "/private/var/at"
STOCK_DENY = {"cron": ["Guest"], "at": []}     # what macOS ships in cron.deny and at.deny
MAX_ACCESS_NAMES = 500                          # rows from one allow or deny file (all its names are counted)
MAX_HOPS = 8
AT_NAME = re.compile(r"^([a-zA-Z=])([0-9a-f]{5})([0-9a-f]{8})$")
AT_HEADER = re.compile(r"^# atrun uid=(\d+) gid=(\d+)$", re.M)
AT_MAIL = re.compile(r"^# mail +(\S{1,255}) +(\d+)$", re.M)
# the second of the three lines crontab writes at the top of a tab: the file it installed, and its ctime(3) time
TAB_INSTALLED = re.compile(r"^# \((.{0,1024}) installed on ([A-Z][a-z]{2} [A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d \d{4})\)$")
TAB_VERSION = re.compile(r"^# \(Cron version -- (.{0,200})\)$")
MAX_LOCAL_FOLDERS = 16
UNCHECKED = ("periodic scripts and settings are read by the layout periodic(8) documents for older macOS, and not yet "
             "checked on a real Mac (macOS 27 has no periodic); cron and at were checked against Apple's own crontab, "
             "atq and at -c on macOS 27.2.1")
BTM_NOTE = ("cron and at on newer macOS: Apple's cron (cron-52) and atrun (system_cmds-1042) run a job only when "
            "Background Task Management has cron enabled (System Settings > General > Login Items & Extensions > "
            "Legacy Background Tasks); "
            "macOS 27.2.1 keeps it in uid -2's BackgroundItems-v18 store (BTMSubsystemCron), which is not here or "
            "has no such setting, so whether these jobs run is not shown")


class _MacReader(L.Reader):
    """linuxpersist's reader, its lookups as case-insensitive as the volume."""

    def __init__(self, volume, disk, index, case_insensitive: bool):
        super().__init__(volume, disk, index)
        self.case_insensitive = case_insensitive

    def live(self, path: str):
        found = [r for r in self.index.lookup_all(path, case_insensitive=self.case_insensitive) if not r["deleted"]]
        return found[0] if found else None

    def children(self, folder: str) -> list:
        row = self.live(folder)
        if row is None or row["kind"] != "dir":
            return []
        found = list(self.index.db.execute(
            "SELECT * FROM entries WHERE deleted = 0 AND parent_path = ?"
            + (" COLLATE NOCASE" if self.case_insensitive else "") + " ORDER BY name LIMIT ?",
            (row["path"], L.MAX_FOLDER + 1)))
        if len(found) > L.MAX_FOLDER:
            self.notes.append(f"{folder}: more than {L.MAX_FOLDER} entries: the first {L.MAX_FOLDER} by name are read")
        return found[:L.MAX_FOLDER]


def _at_job(reader: _MacReader, row, users: dict, atrun: str) -> None:
    name = row["name"]
    found = AT_NAME.match(name)
    if not found:
        reader.add(row, "at job", label=name[:200], note="not named as at names a job (queue letter, 5 hex digits of "
                                                          "job number, 8 of minutes): atrun does not run it")
        return
    queue, number, minutes = found[1], int(found[2], 16), int(found[3], 16)
    try:
        when = datetime.datetime.fromtimestamp(minutes * 60, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, OverflowError, OSError):     # 8 hex digits of minutes reach past 9999 (security review)
        when = f"minute {minutes} since 1970 (past what a date can show)"
    head = (reader.text(row) or "")[:4096]
    header, mail = AT_HEADER.search(head), AT_MAIL.search(head)
    user = None
    if header:
        uid = int(header[1])
        user = users.get(uid, f"uid {uid}")
    said = ["its commands are the file's last lines: read it with cat"]
    if not header:
        said.append("no '# atrun uid=' line, which at writes: atrun does not run it")
    if mail:
        # at writes the login name (getlogin), so a job queued through sudo names who typed it
        said.append(f"queued by the login {mail[1][:64]!r}" + (" (mail its output: yes)" if mail[2] != "0" else ""))
    elif header:
        said.append("no '# mail' line, which at writes: atrun does not run it")
    mode = row["attributes"] if "attributes" in row.keys() else None
    started = isinstance(mode, int) and 0 < mode <= 0o177777 and not mode & 0o100
    if started:
        said.append("its owner's execute bit is off: atrun clears it when it starts a job, so this one was started "
                    "(running, or stopped before atrun removed it)")
    batch = queue.isupper() or queue == "b"
    schedule = (f"batch: once the load average is under 1.5, from {when}" if batch else f"once, at {when}")
    reader.add(row, "at job", user=user, label=f"job {number} (queue {queue})", schedule=schedule,
               disabled=atrun, note="; ".join(said))


def _tab_header(reader: _MacReader, row, users: dict) -> None:
    """The three comment lines crontab writes at the top of a tab: when it was installed (ctime(3): the Mac's local
    clock, no zone) and from what (`-`: piped in; /tmp/crontab.*: `crontab -e`; else the file named). A tab cron
    would not read (named for no user) is said so."""
    lines = (reader.text(row) or "")[:4096].splitlines()[:3]
    installed = TAB_INSTALLED.match(lines[1]) if len(lines) > 1 else None
    version = TAB_VERSION.match(lines[2]) if len(lines) > 2 else None
    said = []
    if installed:
        source = installed[1]
        how = ("piped in (crontab -)" if source == "-" else "edited with crontab -e" if source.startswith(
            "/tmp/crontab.") else "from that file")
        said.append(f"installed on {installed[2]} by the Mac's local clock (no zone in the file), {how}")
        if version:
            said.append(f"cron version {version[1]}")
    else:
        said.append("no 'installed on' line, which crontab writes: the file was written another way")
    if users and row["name"].lower() not in {str(name).lower() for name in users.values()}:
        # cron runs a tab only for a name getpwnam knows; a directory service's accounts are not on the disk
        said.append("no local account has this name, so cron does not run it unless a directory service (such as "
                    "Active Directory) knows it")
    reader.add(row, "crontab", scope="user", user=row["name"][:64],
               label=installed[1][:200] if installed else None, note="; ".join(said))


def _at_spool(reader: _MacReader, users: dict) -> None:
    """at's counter (.SEQ: the last job number it gave, in hex), job output in spool, and tabs crontab did not
    finish installing."""
    row = reader.live(AT_SEQ)
    if row is not None and row["kind"] == "file":
        text = (reader.text(row) or "")[:64].strip()
        if re.fullmatch(r"[0-9a-f]{1,8}", text):
            reader.add(row, "at counter", label=f"last job number {int(text, 16)}",
                       note="at numbers its jobs from 1 in this file, so this many were queued since it was made "
                            "(unless it was reset)")
        else:
            reader.add(row, "at counter", note="not the hex number at writes")
    for entry in reader.children(SPOOL):
        if entry["kind"] == "file":
            reader.add(entry, "at output", label=entry["name"][:200],
                       note="the output of an at job, kept while it runs and until it is mailed: read it with cat")
    for entry in reader.children(TAB_TMP):
        if entry["kind"] == "file":
            reader.add(entry, "crontab", scope="user", label=entry["name"][:200],
                       note="a tab crontab began to install and did not move into tabs: cron does not read it; "
                            "read it with cat")


def _resolve(reader: _MacReader, row):
    """A link followed within the volume, as cron and at follow it (at most MAX_HOPS links): (the row it reaches,
    the path) or (None, why)."""
    path = row["path"]
    for _ in range(MAX_HOPS):
        if row is None:
            return None, f"its link leads to {path}, which is not on this volume"
        if row["kind"] != "symlink":
            return row, path
        target = row["link"] or ""
        # normalised: the index holds /etc/cron.allow, never /usr/lib/cron/../../etc/cron.allow, so a relative link
        # was said to lead off the volume (the engineering review's D-430)
        path = posixpath.normpath(target if target.startswith("/") else f"{path.rsplit('/', 1)[0]}/{target}")
        row = reader.live(path)
    return None, f"more than {MAX_HOPS} links"


def _access(reader: _MacReader) -> list[str]:
    """Rows for each name in cron.allow, cron.deny, at.allow and at.deny (at most MAX_ACCESS_NAMES each, then one row
    for the rest), and a note per tool on who may use it. An entry that is not a file is followed if it is a link,
    else it is a row: present, but not read (the commit security review of 248a5907)."""
    said = []
    for tool in ("cron", "at"):
        found: dict = {}
        for which in ("allow", "deny"):
            entry = reader.live(f"{ACCESS}/{tool}.{which}")
            if entry is None:
                continue
            row, where = _resolve(reader, entry)
            if row is None or row["kind"] != "file":
                why = where if row is None else f"a {row['kind']}, not a file"
                reader.add(entry, f"{tool} {which}", note=f"not read: {why}"
                           + (f" (a link to {entry['link']})" if entry["kind"] == "symlink" else ""))
                found[which] = None
                continue
            via = f" (through the link {entry['path']})" if row is not entry else ""
            names, listed = [], 0
            for number, line in enumerate((reader.text(row) or "").splitlines(), 1):
                line = line[:L.MAX_LINE]
                if not line.strip():
                    continue
                alone = line == line.strip() and " " not in line and "\t" not in line
                if alone:
                    names.append(line)
                listed += 1
                if listed > MAX_ACCESS_NAMES:
                    continue
                reader.add(row, f"{tool} {which}", label=line.strip()[:200], line=number,
                           disabled=(("allowed" if which == "allow" else "denied") + f" to use {tool}") if alone
                           else None,
                           note=(f"not a name to {tool}: a line counts only when it holds the name alone" if not alone
                                 else f"not in effect: {tool}.allow exists" if which == "deny" and "allow" in found
                                 else None if not via else via.strip(" ()")))
            if listed > MAX_ACCESS_NAMES:
                reader.add(row, f"{tool} {which}", note=f"{listed - MAX_ACCESS_NAMES} more lines, not listed one by one "
                                                        f"(their names are counted)")
            found[which] = names
        if "allow" in found:
            said.append(f"{tool}: {tool}.allow is there but not read, so who may use it is not known from here"
                        if found["allow"] is None else
                        f"{tool}: only the {len(found['allow'])} user(s) {tool}.allow lists may use it")
        elif "deny" in found:
            if found["deny"] is None:
                said.append(f"{tool}: {tool}.deny is there but not read, so who may use it is not known from here")
            else:
                stock = found["deny"] == STOCK_DENY[tool]
                said.append(f"{tool}: every user {tool}.deny does not list may use it"
                            + (" (as macOS ships it)" if stock else f" ({len(found['deny'])} listed)"))
        elif reader.live(ACCESS) is not None:
            said.append(f"{tool}: neither {tool}.allow nor {tool}.deny, so "
                        + ("only root may use it" if tool == "at" else "who may use it is site-dependent (crontab(1))"))
    return said


def _periodic_folders(reader: _MacReader) -> list[str]:
    """The local_periodic folders: the last assignment in the defaults, periodic.conf, then .local, its words split
    as sh splits them (quotes removed, a # only at a word's start a comment). A value with $ is shell expansion this
    reader does not follow: its literal folders are read and a note says so."""
    import shlex

    value, where = LOCAL_PERIODIC, None
    for path in PERIODIC_CONF:
        for number, line in enumerate((reader.text(reader.live(path)) or "").splitlines(), 1):
            line = line.strip()     # linear, the whole line: a folder at its end is not cut off (the security review)
            if not line.startswith("local_periodic="):
                continue
            rest = line[len("local_periodic="):]
            try:
                words = shlex.split(rest, comments=True, posix=True)
            except ValueError as exc:
                reader.notes.append(f"{path}:{number}: local_periodic not read as sh would ({exc}): "
                                    f"{rest[:500]!r}; its folders are not listed")
                continue
            value, where = " ".join(words), f"{path}:{number}"
    if "$" in value:
        reader.notes.append(f"{where}: local_periodic uses shell expansion, not followed: {value[:500]!r}")
    folders = [f for f in value.split() if f.startswith("/")]
    if len(folders) > MAX_LOCAL_FOLDERS:
        reader.notes.append(f"local_periodic names {len(folders)} folders: the first {MAX_LOCAL_FOLDERS} are read")
    return folders[:MAX_LOCAL_FOLDERS]


def _periodic(reader: _MacReader) -> None:
    for path in PERIODIC_CONF[1:]:              # the defaults are Apple's: what changes them is listed
        row = reader.live(path)
        for number, line in enumerate((reader.text(row) or "").splitlines(), 1):
            found = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)=(.*)$", line[:L.MAX_LINE])
            if found:
                reader.add(row, "periodic setting", user="root", label=found[1], program=found[2].strip()[:1000],
                           line=number)
    folders = [(PERIODIC, "")] + [(f, "local") for f in _periodic_folders(reader)]
    for base, local in folders:
        for period in PERIODS:
            for row in reader.children(f"{base}/{period}"):
                if row["kind"] in ("file", "symlink") and not row["name"].startswith("."):
                    reader.add(row, "periodic script", user="root", label=row["name"], program=row["path"],
                               schedule=period, note="a local_periodic folder" if local else None)


def find(volume, disk, index, case_insensitive: bool, users: dict, overrides: dict,
         btm_cron: tuple | None = None) -> tuple[list[dict], list[str]]:
    """(rows, notes) of a Mac's cron jobs, at jobs and periodic scripts, in linuxpersist's row form. `btm_cron` is
    (on, the store's path) from Background Task Management's uid -2 store, or None where it has no such setting."""
    reader = _MacReader(volume, disk, index, case_insensitive)

    def part(what, run):
        try:
            run()
        except Exception as exc:     # a crafted file can fail anywhere: that place is a note, the others are read
            reader.notes.append(f"{what}: not read: {type(exc).__name__}: {str(exc)[:200]}")

    def cron():
        L._cron(reader, reader.live(CRONTAB), None, "system")
        for row in reader.children(TABS):
            if row["kind"] == "file" and not row["name"].startswith("."):
                part(row["path"], lambda row=row: L._cron(reader, row, row["name"], "user"))
                part(row["path"], lambda row=row: _tab_header(reader, row, users))

    def atrun_state() -> str:
        on = overrides.get("com.apple.atrun")
        if on is not None:
            return f"atrun {'disabled' if on else 'enabled'} (launchd override)"
        row = reader.live(ATRUN)
        if row is None or row["kind"] != "file":
            return "atrun: no launchd override, and its plist is not here (it is on the system volume)"
        try:
            if (row["size"] or 0) > P.MAX_PLIST:
                raise ValueError(f"{row['size']} bytes, larger than {P.MAX_PLIST}")
            job = P.job(b"".join(files.stream(volume, disk, row)))
        except Exception as exc:
            return f"atrun: no launchd override, and its plist not read ({str(exc)[:200]})"
        if job is None:
            return "atrun: no launchd override, and its plist is not a launchd property list"
        state = "disabled" if job["disabled_key"] else "enabled"
        return f"atrun {state} (its plist's Disabled key; no launchd override)"

    atrun = None

    def at():
        nonlocal atrun
        for row in reader.children(JOBS):
            if atrun is None:
                atrun = atrun_state()
            if row["kind"] == "file" and not row["name"].startswith("."):
                part(row["path"], lambda row=row: _at_job(reader, row, users, atrun))

    access: list[str] = []
    part("cron", cron)
    part("at", at)
    part("at's counter and output", lambda: _at_spool(reader, users))
    part("periodic", lambda: _periodic(reader))
    # last: its rows cannot use up the rows of what runs (the commit security review of 248a5907)
    part("who may use cron and at", lambda: access.extend(_access(reader)))
    rows = [row for row in reader.rows if row is not None]
    if any(row["kind"].startswith("periodic") for row in rows):
        reader.notes.append(UNCHECKED)
    if any(row["kind"] in ("cron job", "at job") for row in rows):
        if btm_cron is None:
            reader.notes.append(BTM_NOTE)
        else:
            on, where = btm_cron
            reader.notes.append(f"Background Task Management has cron {'on' if on else 'off'} (BTMSubsystemCron "
                                f"{str(on).lower()} in {where}'s settings; Login Items & "
                                "Extensions calls it Legacy Background Tasks): Apple's cron and atrun run a job only "
                                "when it is on (research log 103)")
            if not on:
                for row in rows:
                    if row["kind"] in ("cron job", "at job"):
                        off = "off in Background Task Management (BTMSubsystemCron false)"
                        row["disabled"] = f"{row['disabled']}; {off}" if row["disabled"] else off
    if access:
        reader.notes.append("who may use cron and at, from their allow and deny files: " + "; ".join(access))
    return rows, reader.notes
