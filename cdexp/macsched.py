"""macOS's scheduled jobs: cron, at and periodic, for `persistence` on a Mac.

What macOS runs them from, as the macOS 27.0.1 VM's own programs name it:
- cron (/usr/sbin/cron, launchd job com.vix.cron): /etc/crontab, whose lines carry a USER field, and each user's
  crontab in /usr/lib/cron/tabs, a link to /private/var/at/tabs, named for the user. The binary names no cron.d.
  launchd starts cron when /etc/crontab exists or a crontab is put in tabs (KeepAlive PathState, QueueDirectories).
- at (/usr/bin/at, /usr/libexec/atrun, launchd job com.apple.atrun): queued jobs in /usr/lib/cron/jobs. Each file is
  named "%c%5lx%8lx": the queue letter, the job number and the time to run in minutes since 1970, in hex; it begins
  "#!/bin/sh" and "# atrun uid=N gid=N". com.apple.atrun's own plist disables it, so a queued job runs only where launchd's override enables
  it.
- periodic (/usr/sbin/periodic, on older macOS; not on the macOS 27 VM): the scripts in
  /etc/periodic/daily, weekly and monthly, and in the folders periodic.conf's local_periodic names
  (/usr/local/etc/periodic by default); /etc/periodic.conf and periodic.conf.local change its settings.

cron and at were checked on a real Mac running macOS 27.2.1 (2026-11-23, tools/mac-cron-collector: a test crontab
and two at jobs, copied as root): the jobs read from the tab file are those `crontab -l` lists (it leaves out the
file's three-line header, which is comments), and each at job's number, queue, run time (minutes since 1970, UTC)
and user are those `atq` gives, its file what `at -c` prints, its command after the environment at saves. periodic
is not checked: macOS 27 has none.
"""

from __future__ import annotations

import datetime
import re

from . import files, linuxpersist as L, persistence as P

CRONTAB = "/private/etc/crontab"
TABS = "/private/var/at/tabs"
JOBS = "/private/var/at/jobs"
PERIODS = ("daily", "weekly", "monthly")
PERIODIC = "/private/etc/periodic"
PERIODIC_CONF = ("/private/etc/defaults/periodic.conf", "/private/etc/periodic.conf",
                 "/private/etc/periodic.conf.local")
LOCAL_PERIODIC = "/usr/local/etc/periodic"
ATRUN = "/System/Library/LaunchDaemons/com.apple.atrun.plist"
AT_NAME = re.compile(r"^([a-zA-Z=])([0-9a-f]{5})([0-9a-f]{8})$")
AT_HEADER = re.compile(r"^# atrun uid=(\d+) gid=(\d+)$", re.M)
MAX_LOCAL_FOLDERS = 16
UNCHECKED = ("periodic scripts and settings are read by the layout periodic(8) documents for older macOS, and not yet "
             "checked on a real Mac (macOS 27 has no periodic); cron and at were checked against Apple's own crontab, "
             "atq and at -c on macOS 27.2.1")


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
    except (ValueError, OverflowError, OSError):     # 8 hex digits of minutes reach past year 9999 (the security review)
        when = f"minute {minutes} since 1970 (past what a date can show)"
    header = AT_HEADER.search((reader.text(row) or "")[:4096])
    user = None
    if header:
        uid = int(header[1])
        user = users.get(uid, f"uid {uid}")
    reader.add(row, "at job", user=user, label=f"job {number} (queue {queue})", schedule=f"once, at {when}",
               disabled=atrun, note="its commands are the file's last lines: read it with cat"
               + ("" if header else "; no '# atrun uid=' line, which at writes"))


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


def find(volume, disk, index, case_insensitive: bool, users: dict, overrides: dict) -> tuple[list[dict], list[str]]:
    """(rows, notes) of a Mac's cron jobs, at jobs and periodic scripts, in linuxpersist's row form."""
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

    part("cron", cron)
    part("at", at)
    part("periodic", lambda: _periodic(reader))
    rows = [row for row in reader.rows if row is not None]
    if any(row["kind"].startswith("periodic") for row in rows):
        reader.notes.append(UNCHECKED)
    return rows, reader.notes
