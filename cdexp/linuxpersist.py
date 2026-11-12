"""What a Linux root starts by itself, and who may log in without a password, from its own files (for
`persistence`, beside macOS's launchd):

- cron: /etc/crontab and /etc/cron.d/* (minute hour day month weekday USER command), users' crontabs in
  /var/spool/cron/crontabs (Debian) or /var/spool/cron (Red Hat) (no USER field: the file's name is the user),
  /etc/anacrontab (period delay id command), the scripts in /etc/cron.hourly, .daily, .weekly and .monthly, and at's
  queued jobs (/var/spool/cron/atjobs, /var/spool/at): named, not parsed;
- systemd: the unit files in /etc/systemd/system (the administrator's; with `every`, the packages' in
  /lib/systemd/system and /usr/lib/systemd/system too) and users' in ~/.config/systemd/user: ExecStart, User, and
  whether a link in a *.wants or *.requires folder enables it. A link there to a unit not listed is a row too;
- SysV init: /etc/init.d/* scripts, enabled when /etc/rcN.d (or /etc/rc.d/rcN.d) has an S link to it; and upstart's
  /etc/init/*.conf jobs (exec, or that it has a script);
- /etc/rc.local and /etc/rc.d/rc.local: each command line (not comments, not `exit 0`);
- /etc/ld.so.preload: each library the loader puts into every program (seldom there at all: a rootkit's place);
- SSH authorized_keys (and authorized_keys2) of root and every /home user: each key's type, comment, options and
  SHA-256 fingerprint as `ssh-keygen -l` gives it.

Shell start files (~/.bashrc, /etc/profile.d), PAM modules, udev rules, kernel modules and setuid files are other
places and are not read here: a note says so. Every row carries its file's created and modified times, which is
where to look first: a start entry written at the time of an intrusion. Every file is evidence: sizes are capped,
every list is bounded, and a line in no known form is left out.
"""

from __future__ import annotations

import base64
import hashlib
import re

from . import files

MAX_FILE = 1 << 20
MAX_FOLDER = 2000               # files of one folder looked at
MAX_ROWS = 20_000
CRON_PERIODS = ("hourly", "daily", "weekly", "monthly")
CRON_LINE = re.compile(r"^(?P<when>@\w+|\S+\s+\S+\s+\S+\s+\S+\s+\S+)\s+(?P<rest>.+)$")
KEY_TYPES = ("ssh-rsa", "ssh-dss", "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
             "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com")
NOT_READ = ("not read here: shell start files (~/.bashrc, ~/.profile, /etc/profile.d), PAM modules, udev rules, "
            "kernel modules (/etc/modules), setuid files and anything a package's own scripts start")


def _iso(ns) -> str | None:
    import datetime

    if ns is None:
        return None
    try:
        when = datetime.datetime.fromtimestamp(int(ns) // 1_000_000_000, datetime.timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


class Reader:
    def __init__(self, volume, disk, index):
        self.volume, self.disk, self.index = volume, disk, index
        self.notes: list = []
        self.rows: list = []

    def live(self, path: str):
        found = [row for row in self.index.lookup_all(path) if not row["deleted"]]
        return found[0] if found else None

    def children(self, folder: str) -> list:
        row = self.live(folder)
        if row is None or row["kind"] != "dir":
            return []
        found = list(self.index.db.execute("SELECT * FROM entries WHERE deleted = 0 AND parent_path = ? ORDER BY "
                                           "name LIMIT ?", (row["path"], MAX_FOLDER + 1)))
        if len(found) > MAX_FOLDER:
            self.notes.append(f"{folder}: more than {MAX_FOLDER} entries: the first {MAX_FOLDER} by name are read")
        return found[:MAX_FOLDER]

    def text(self, row) -> str | None:
        if row is None or row["kind"] != "file":
            return None
        if (row["size"] or 0) > MAX_FILE:       # checked before the read, so a huge file is never read whole
            self.notes.append(f"{row['path']}: {row['size']} bytes, larger than {MAX_FILE}: not read")
            return None
        try:
            return b"".join(files.stream(self.volume, self.disk, row))[:MAX_FILE].decode("utf-8", "replace")
        except Exception as exc:
            self.notes.append(f"{row['path']}: not read: {str(exc)[:200]}")
            return None

    def add(self, row, kind: str, **fields) -> None:
        if len(self.rows) >= MAX_ROWS:
            if len(self.rows) == MAX_ROWS:
                self.notes.append(f"more than {MAX_ROWS} rows: the rest are not listed")
                self.rows.append(None)
            return
        line = fields.pop("line", None)
        self.rows.append({"kind": kind, "scope": fields.pop("scope", "system"), "user": fields.pop("user", None),
                          "label": fields.pop("label", None), "program": fields.pop("program", None),
                          "schedule": fields.pop("schedule", None), "disabled": fields.pop("disabled", None),
                          "path": row["path"] + (f":{line}" if line else ""), "created": _iso(row["btime"]),
                          "modified": _iso(row["mtime"]), "note": fields.pop("note", None)})


def _cron(reader: Reader, row, user: str | None, scope: str) -> None:
    """A crontab's jobs. With `user` None the lines carry a USER field (/etc/crontab, /etc/cron.d)."""
    text = reader.text(row)
    for number, raw in enumerate((text or "").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", line):
            continue                    # a comment, or an environment setting (SHELL=, PATH=, MAILTO=)
        found = CRON_LINE.match(line)
        if not found:
            continue
        rest, who = found["rest"], user
        if user is None:
            who, _, rest = rest.partition(" ") if " " in rest or "\t" not in rest else rest.partition("\t")
            who, rest = who.strip(), rest.strip()
            if "\t" in who:             # USER<TAB>command
                who, _, tail = who.partition("\t")
                rest = (tail + " " + rest).strip()
        reader.add(row, "cron job", scope=scope, user=who[:64] or None, schedule=" ".join(found["when"].split()),
                   program=rest[:1000], line=number)


def _anacron(reader: Reader, row) -> None:
    for number, raw in enumerate((reader.text(row) or "").splitlines(), 1):
        words = raw.split("#", 1)[0].split(None, 3)
        if len(words) == 4 and (words[0].isdigit() or words[0].startswith("@")) and words[1].isdigit():
            reader.add(row, "anacron job", user="root", label=words[2][:200], program=words[3][:1000],
                       schedule=f"every {words[0]} day(s), {words[1]} min after start", line=number)


def _unit(reader: Reader, row, scope: str, user: str | None, enabled: dict) -> None:
    text = reader.text(row)
    if text is None:
        return
    starts, runs_as, wanted = [], None, []
    for raw in text.splitlines():
        key, eq, value = raw.strip().partition("=")
        key, value = key.strip(), value.strip()
        if not eq:
            continue
        if key in ("ExecStart", "ExecStartPre", "ExecStartPost") and value and len(starts) < 8:
            starts.append(value[:600])
        elif key == "User":
            runs_as = value[:64]
        elif key in ("WantedBy", "RequiredBy") and len(wanted) < 8:
            wanted.append(value[:200])
    links = enabled.pop(row["name"], [])
    reader.add(row, "systemd unit", scope=scope, user=user or runs_as, label=row["name"],
               program=" ; ".join(starts) or None, schedule=", ".join(wanted) or None,
               disabled="enabled (linked from " + ", ".join(links[:4]) + ")" if links else
               "not enabled (no link in a .wants folder)" if row["name"].endswith((".service", ".timer", ".socket"))
               else None)


def _systemd(reader: Reader, folder: str, scope: str, user: str | None) -> None:
    entries = reader.children(folder)
    enabled: dict = {}          # unit name -> the .wants/.requires folders linking to it
    links = []
    for entry in entries:
        if entry["kind"] == "dir" and entry["name"].endswith((".wants", ".requires")):
            for link in reader.children(entry["path"]):
                enabled.setdefault(link["name"], []).append(entry["name"])
                links.append((link, entry["name"]))
    for entry in entries:
        if entry["kind"] == "file" and entry["name"].endswith((".service", ".timer", ".socket", ".path", ".mount")):
            _unit(reader, entry, scope, user, enabled)
        elif entry["kind"] == "symlink" and entry["name"].endswith((".service", ".timer", ".socket")):
            masked = entry["link"] == "/dev/null"
            reader.add(entry, "systemd unit", scope=scope, user=user, label=entry["name"],
                       disabled="masked (a link to /dev/null)" if masked else None,
                       note=None if masked else f"a link to {entry['link']}")
            enabled.pop(entry["name"], None)
    for link, where in links:   # enabled units whose file is elsewhere (a package's, in /lib/systemd/system)
        if link["name"] in enabled:
            enabled.pop(link["name"])
            reader.add(link, "systemd unit", scope=scope, user=user, label=link["name"],
                       disabled=f"enabled (linked from {where})",
                       note=f"the unit file is {link['link']}" if link["link"] else None)


def _init(reader: Reader) -> None:
    started: dict = {}          # script name -> the runlevels with an S link
    for base in ("/etc", "/etc/rc.d"):
        for level in "S0123456":
            for link in reader.children(f"{base}/rc{level}.d"):
                found = re.match(r"^S\d\d(.+)$", link["name"])
                if found:
                    started.setdefault(found[1], set()).add(level)
    for folder in ("/etc/init.d", "/etc/rc.d/init.d"):
        for row in reader.children(folder):
            if row["kind"] not in ("file", "symlink") or row["name"].startswith(".") or row["name"] in ("README",
                                                                                                      "skeleton"):
                continue
            levels = sorted(started.get(row["name"], ()))
            reader.add(row, "init script", label=row["name"], program=row["path"],
                       schedule=("runlevels " + ",".join(levels)) if levels else None,
                       disabled=None if levels else "not started in any runlevel (no S link in rcN.d)",
                       note=f"a link to {row['link']}" if row["kind"] == "symlink" and row["link"] else None)
        if reader.children(folder):
            break
    for row in reader.children("/etc/init"):            # upstart
        if row["kind"] != "file" or not row["name"].endswith(".conf"):
            continue
        # a line at a time, each stripped and matched from its start: "^\s*" over a file of newlines tried every
        # line from every line (the commit security review of d0478a2)
        run = on = None
        script = manual = False
        for raw in (reader.text(row) or "").splitlines():
            line = raw.strip()
            if run is None and line.startswith(("exec ", "exec\t")):
                run = line[5:].strip()[:600]
            elif on is None and line.startswith("start on "):
                on = line[9:].strip()[:300]
            elif line == "script":
                script = True
            elif line == "manual":
                manual = True
        reader.add(row, "upstart job", label=row["name"][:-5],
                   program=run or ("(a script block)" if script else None),
                   schedule=("start on " + on) if on else None, disabled="manual" if manual else None)


def _rc_local(reader: Reader) -> None:
    for path in ("/etc/rc.local", "/etc/rc.d/rc.local"):
        row = reader.live(path)
        for number, raw in enumerate((reader.text(row) or "").splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#") or re.fullmatch(r"exit\s+0", line):
                continue
            reader.add(row, "rc.local command", user="root", program=line[:1000], line=number)


def _preload(reader: Reader) -> None:
    row = reader.live("/etc/ld.so.preload")
    for number, raw in enumerate((reader.text(row) or "").splitlines(), 1):
        for library in raw.split("#", 1)[0].replace(":", " ").split():
            reader.add(row, "ld.so preload", program=library[:1000], line=number,
                       note="loaded into every program the system starts: seldom used, and a known place for a "
                            "rootkit's library")


def key_fingerprint(blob: str) -> str | None:
    """SHA256:... of a public key's base64 body, as `ssh-keygen -l` prints it; None when it is not base64."""
    try:
        raw = base64.b64decode(blob, validate=True)
    except Exception:
        return None
    return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")


def _keys(reader: Reader, home: str, user: str) -> None:
    for name in ("authorized_keys", "authorized_keys2"):
        row = reader.live(f"{home}/.ssh/{name}")
        for number, raw in enumerate((reader.text(row) or "").splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            words = line.split()
            at = next((i for i, w in enumerate(words) if w in KEY_TYPES), None)
            if at is None or at + 1 >= len(words):
                reader.add(row, "authorized key", scope="user", user=user, line=number,
                           note="not in a known form (no key type this reader knows)")
                continue
            print_ = key_fingerprint(words[at + 1])
            options = " ".join(words[:at])[:500] or None
            reader.add(row, "authorized key", scope="user", user=user, line=number,
                       label=" ".join(words[at + 2:])[:200] or None,
                       program=f"{words[at]} {print_ or '(key not base64)'}",
                       schedule=options,          # the key's options: command="...", from="...", no-pty
                       note="may log in as this user without its password" + (
                           "; restricted by its options" if options else ""))


def find(volume, disk, index, every: bool = False) -> tuple[list[dict], list[str], bool]:
    """(rows, notes, whether a Linux root is here) for `persistence`."""
    reader = Reader(volume, disk, index)
    if all(reader.live(p) is None for p in ("/etc/passwd", "/etc/crontab", "/etc/init.d", "/etc/systemd",
                                            "/etc/fstab")):
        return [], [], False
    _cron(reader, reader.live("/etc/crontab"), None, "system")
    for row in reader.children("/etc/cron.d"):
        if row["kind"] == "file" and not row["name"].startswith(".") and "." not in row["name"].strip("."):
            _cron(reader, row, None, "system")
        elif row["kind"] == "file" and not row["name"].startswith("."):
            reader.notes.append(f"{row['path']}: not run by cron (a name with a dot in it is skipped), not read")
    for folder in ("/var/spool/cron/crontabs", "/var/spool/cron"):
        for row in reader.children(folder):
            if row["kind"] == "file":
                _cron(reader, row, row["name"], "user")
    _anacron(reader, reader.live("/etc/anacrontab"))
    for period in CRON_PERIODS:
        for row in reader.children(f"/etc/cron.{period}"):
            if row["kind"] in ("file", "symlink") and not row["name"].startswith("."):
                reader.add(row, "cron script", user="root", label=row["name"], program=row["path"], schedule=period)
    for folder in ("/var/spool/cron/atjobs", "/var/spool/at"):
        for row in reader.children(folder):
            if row["kind"] == "file" and not row["name"].startswith("."):
                reader.add(row, "at job", label=row["name"], note="a queued at job: read it with cat")
    _systemd(reader, "/etc/systemd/system", "system", None)
    if every:
        for folder in ("/lib/systemd/system", "/usr/lib/systemd/system"):
            _systemd(reader, folder, "package", None)
    _init(reader)
    _rc_local(reader)
    _preload(reader)
    homes = [("/root", "root")] + [(row["path"], row["name"]) for row in reader.children("/home")
                                   if row["kind"] == "dir"]
    for home, user in homes:
        _keys(reader, home, user)
        _systemd(reader, f"{home}/.config/systemd/user", "user", user)
    rows = [row for row in reader.rows if row is not None]
    reader.notes.append(NOT_READ)
    return rows, reader.notes, True
