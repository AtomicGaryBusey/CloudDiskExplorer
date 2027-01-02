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

- shell start files: /etc/profile, /etc/profile.d/*, /etc/bash.bashrc, /etc/bashrc, /etc/environment, /etc/zshrc
  and each user's ~/.bashrc, ~/.bash_profile, ~/.bash_login, ~/.profile, ~/.bash_logout, ~/.zshrc, ~/.zprofile:
  each file as a row (its times are what to look at first), and each line that starts something in a way a shell
  start file seldom needs to (a download piped or run, a program put in the background, a decoded payload, eval, a
  common command replaced by an alias or function, LD_PRELOAD, PROMPT_COMMAND, a trap) as a row of its own;
- PAM (/etc/pam.d/*): each line that runs a program (pam_exec, pam_script), loads a module by its full path (not
  one of the system's own folders), or lets every authentication through (pam_permit in an auth stack).

PAM's other lines, udev rules and kernel modules are other places and are not read here: a note says
so. Every row carries its file's created and modified times, which is
where to look first: a start entry written at the time of an intrusion. Every file is evidence: sizes are capped,
every list is bounded, and a line in no known form is left out.
"""

from __future__ import annotations

import base64
import hashlib
import json
import posixpath
import re

from . import bounded, unixtext
from . import files
from .names import mode_text
from .unread import Notes

MAX_FILE = 1 << 20
MAX_FOLDER = 2000               # files of one folder looked at
MAX_ROWS = 20_000
CRON_PERIODS = ("hourly", "daily", "weekly", "monthly")
# a cron time field: a number or * to begin with (then lists, ranges, steps), or a month's or weekday's 3-letter name
CRON_FIELD = r"(?:[0-9*?~][0-9A-Za-z*/,\-?LW#~]*|[A-Za-z]{3}(?:[-,/][0-9A-Za-z]{1,3})*)"   # (~: cronie's random)
CRON_LINE = re.compile(rf"^(?P<when>@\w+|{CRON_FIELD}(?:[ \t]+{CRON_FIELD}){{4}})[ \t]+(?P<rest>.+)$")
# Debian's cron runs a file of /etc/cron.d only when its name is letters, digits, _ and -; cronie (Red Hat) runs any
# but one starting with a dot or #, or ending in ~, .rpmsave, .rpmorig or .rpmnew (from their manual pages; not
# checked against their source here). The image does not say which cron reads it, so every file is read.
CRON_D_DEBIAN = re.compile(r"^[A-Za-z0-9_-]+$")
CRON_D_CRONIE_SKIPS = (".rpmsave", ".rpmorig", ".rpmnew", "~")
MAX_LINE = 8192
MAX_EXEC_LINES = 64             # Exec lines of one unit shown; past it the row says how many more
MAX_KEY_LINE = 1 << 16          # an authorized_keys line: a large key after long options
CRON_ENV_USUAL = ("PATH", "MAILTO", "MAILFROM", "HOME", "LOGNAME", "CRON_TZ", "TZ", "RANDOM_DELAY",
                  "START_HOURS_RANGE", "CONTENT_TYPE", "CONTENT_TRANSFER_ENCODING")
KEY_TYPES = ("ssh-rsa", "ssh-dss", "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
             "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com")
# OpenSSH certificates of those keys (PROTOCOL.certkeys): a line may hold one, signed by a certificate authority
CERT_TYPES = ("ssh-rsa-cert-v01@openssh.com", "ssh-dss-cert-v01@openssh.com", "ssh-ed25519-cert-v01@openssh.com",
              "ecdsa-sha2-nistp256-cert-v01@openssh.com", "ecdsa-sha2-nistp384-cert-v01@openssh.com",
              "ecdsa-sha2-nistp521-cert-v01@openssh.com", "sk-ssh-ed25519-cert-v01@openssh.com",
              "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com")
MAX_KEY_TYPE = 64               # a key type named by its own key body: longer is not taken as one
NOT_READ = ("not read here: udev rules, kernel modules (/etc/modules), systemd generators and timers' "
            "own schedules, and anything a package's own scripts start; of PAM, only the lines that run a program, "
            "load a module by its full path or let every authentication through; of shell start files, the lines "
            "below are those that start something unusual for one: read the file for the rest")
SHELL_SYSTEM = ("/etc/profile", "/etc/bash.bashrc", "/etc/bashrc", "/etc/environment", "/etc/zshrc", "/etc/zsh/zshrc",
                "/etc/zprofile")
SHELL_USER = (".bashrc", ".bash_profile", ".bash_login", ".profile", ".bash_logout", ".zshrc", ".zprofile")
COMMON = r"(?:sudo|su|ssh|ls|cd|ps|netstat|ss|passwd|who|w|last|lsof|top|find|du|df|ip|ifconfig|cat|history)"
# The exact stock forms, each a whole command: eval of one of these, nothing else in the substitution, and nothing after
# it but the end of the line, a comment or the next command (;, &&, ||). An explicit list, not a pattern of "safe"
# words (the commit reviews of 66d66969, 03945ffd and 7e222a36: a stock name at the start, an environment prefix such
# as PATH=, or a second argument had each excused an eval). Debian's and Ubuntu's ~/.bashrc evaluate lesspipe and
# dircolors (the OSDFCon 2019 web server); the rest are common tools' own setup lines.
_STOCK_SUBSTITUTIONS = (
    r"(?:SHELL=/bin/sh\s+)?(?:/usr/bin/)?lesspipe",
    r"dircolors(?:\s+-b)?(?:\s+~/\.dircolors)?",
    r"ssh-agent(?:\s+-[sc])?",
    r"(?:/opt/homebrew/bin/|/usr/local/bin/|/home/linuxbrew/\.linuxbrew/bin/)?brew\s+shellenv",
    r"(?:pyenv|rbenv)\s+init\s+-(?:\s+(?:bash|zsh))?",
    r"(?:direnv\s+hook|starship\s+init|zoxide\s+init)\s+(?:bash|zsh)",
)
EVAL_STOCK = re.compile(r"""\beval\s+(?:(?P<q>["']?)\$\(\s*(?:""" + "|".join(_STOCK_SUBSTITUTIONS) + r""")\s*\)(?P=q)"""
                        r"""|`\s*(?:""" + "|".join(_STOCK_SUBSTITUTIONS) + r""")\s*`)(?=\s*(?:$|;|&&|\|\|)|\s+#)""")
FETCHERS = re.compile(r"\b(?:curl|wget|fetch|nc|ncat|netcat|socat|base64)\b|/dev/tcp/")


class _Test:
    """A check by a function, used where a regular expression would backtrack on a long line (the commit review)."""

    def __init__(self, test):
        self.search = test


def _eval_line(line: str) -> bool:
    """eval, except the exact stock forms; never excused when the line also fetches, connects or decodes. The stock
    forms are taken out whole; any eval left is flagged."""
    if not re.search(r"\beval\b", line):
        return False
    return bool(re.search(r"\beval\b", EVAL_STOCK.sub(" ", line))) or bool(FETCHERS.search(line))


def _alias_away(line: str) -> bool:
    """An alias of a common command whose value is not that command followed only by option words (no ; | & $( or
    backquote): alias ls='ls --color=auto' is stock; alias sudo='/tmp/.s' and alias ls='ls; /tmp/x' are not."""
    m = re.match(rf"^\s*alias\s+(?P<name>{COMMON})=(?P<value>.*)$", line)
    if not m:
        return False
    whole = m.group("value")
    # shell text anywhere after `alias NAME=`, inside the quotes or outside them (a second definition, a command
    # after it): the commit review of 66d66969
    if any(ch in whole for ch in (";", "|", "&", "$(", "`", ">", "<")):
        return True
    value = whole.strip()
    if value[:1] in ("'", '"'):
        value = value[1:].rsplit(value[0], 1)[0] if value[0] in value[1:] else value[1:]
    words = value.split()
    first = words[0] if words else ""
    for prefix in ("command", "builtin", "\\"):
        if first == prefix and len(words) > 1:
            first = words[1]
            words = words[1:]
    first = first.lstrip("\\")
    # every word after the command an option word (the commit review of 03945ffd: only the second was looked at);
    # no option carrying a value but ls's colour and layout ones, and no options at all on ssh, sudo or su, whose
    # options can run a program (ProxyCommand, -A) (the commit review of 9912eae1)
    if first != m.group("name") or any(not w.startswith("-") for w in words[1:]):
        return True
    # only the stock option words of a few commands; any other option, or any on another command, is said (the
    # commit review of 14a67748: an option can carry a value without an =)
    return not all(_stock_option(m.group("name"), w) for w in words[1:])


def _fetches(line: str) -> str | None:
    """"run" when a line fetches (curl, wget, fetch) and pipes to a shell, writes a file (-o, -O, >) or runs what it
    got; "fetch" when it only fetches (a start file seldom does); None when neither. Separate searches, no bounded
    gap between them (the commit review of 66d66969)."""
    if not re.search(r"\b(?:curl|wget|fetch)\b", line):
        return None
    if re.search(r"\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\s-o\s|\s-O\b|>|\bsource\b|\s\.\s", line):
        return "run"
    return "fetch"


def _scan(line: str) -> tuple[bool, bool]:
    """(quotes left open at the end of the line, a lone & outside quotes), read as bash reads a line: '...' quotes
    everything; "..." quotes all but a backslash's next character; outside quotes a backslash escapes the next
    character, and a # that starts a word begins a comment. A lone & is not part of &&, |&, &> or >&. A small scanner
    of its own: shlex read a quoted # as a comment in one mode and PS1='# ' as unclosed in the other (the commit
    reviews of 7e222a36 and 9912eae1, and the OSDFCon web server's stock files)."""
    state, prev, background = None, " ", False
    escaped_at = -2                 # the index of the last character a backslash escaped: no operator
    inside, backquoted = 0, False   # command substitutions open inside double quotes (the commit review of 14a67748)
    text = line[:MAX_LINE]
    n = 0
    while n < len(text):
        ch = text[n]
        if state == "$'":           # ANSI-C quoting: a backslash escapes the next character (the commit review)
            if ch == "\\":
                n += 1
            elif ch == "'":
                state = None
        elif state == "'":
            if ch == "'":
                state = None
        elif state == '"':
            if ch == "\\":
                n += 1
            elif ch == '"' and not inside:
                state = None
            elif ch == "$" and text[n + 1:n + 2] == "(":
                inside += 1         # a command substitution inside double quotes runs as unquoted text
                n += 1
            elif ch == "`":
                inside += -1 if backquoted else 1
                backquoted = not backquoted
            elif ch == ")" and inside:
                inside -= 1
            elif ch == "&" and inside:
                before = text[n - 1] if n and escaped_at != n - 1 else ""
                after = text[n + 1] if n + 1 < len(text) else ""
                if before not in ("&", "|", ">") and after not in ("&", ">"):
                    background = True
        else:
            if ch == "\\":
                n += 1
                escaped_at = n
            elif ch == "'" and prev == "$" and escaped_at != n - 1:
                state = "$'"
            elif ch in ("'", '"'):
                state = ch
            elif ch == "#" and (prev.isspace() or prev in ";&|()"):
                break
            elif ch == "&":
                # an operator's & joins the character before it only when that one was not escaped (\&& is a
                # literal & and then a lone &: the commit review of 14a67748)
                before = text[n - 1] if n and escaped_at != n - 1 else ""
                after = text[n + 1] if n + 1 < len(text) else ""
                if before not in ("&", "|", ">") and after not in ("&", ">"):
                    background = True
        prev = ch
        n += 1
    return state is not None, background


def _stock_option(command: str, word: str) -> bool:
    """Whether `word` is an option a distribution's or a user's ordinary alias gives `command`: ls's listing and colour
    options, df's and du's size ones. An explicit list: anything else is not stock."""
    if command == "ls":
        return bool(re.fullmatch(r"-[aAlhFCt1rSsXdpGv]+|--(?:color|colour)=(?:auto|always|never|tty)"
                                 r"|--group-directories-first|--classify|--human-readable", word))
    if command in ("df", "du"):
        return bool(re.fullmatch(r"-[hHTc]+|--si|--human-readable", word))
    return False


def _background(line: str) -> bool:
    """A command put in the background: a lone & outside quotes (_scan)."""
    return "&" in line and _scan(line)[1]


def _unclosed(line: str) -> bool:
    """A line whose quotes do not close: it goes on from, or into, another line, so what it does cannot be read from
    it alone (the commit review of 9912eae1). Said, so it is read, never taken as quiet."""
    return ("'" in line or '"' in line) and _scan(line)[0]


# what a shell start file seldom does, each with what it means (a line can match more than one; the first is said)
SHELL_NOTABLE = [
    (_Test(lambda line: _fetches(line) == "run"), "downloads something and runs or keeps it"),
    (re.compile(r"\bbase64\s+(?:-d|--decode)\b|\bxxd\s+-r\b|\bopenssl\s+enc\b"), "decodes a payload"),
    (re.compile(r"\b(?:nc|ncat|netcat|socat)\b|/dev/tcp/|/dev/udp/"), "opens a network connection"),
    (_Test(_eval_line), "runs text as a command (eval)"),
    (re.compile(r"\bLD_PRELOAD\s*="), "puts a library into every program it starts (LD_PRELOAD)"),
    (re.compile(r"\bPROMPT_COMMAND\s*="), "runs a command before every prompt (PROMPT_COMMAND)"),
    (re.compile(r"^\s*trap\b"), "runs a command on a signal or at exit (trap)"),
    (re.compile(rf"^\s*alias\s+{COMMON}=[^#\n|]{{0,400}}\|\s*(?:grep\s+-v|egrep\s+-v|sed\s|awk\s)"),
     "filters what a command prints (a way to hide a process, file or connection)"),
    (_Test(_alias_away), "replaces a common command with an alias"),
    (re.compile(rf"^\s*(?:function\s+{COMMON}\b|{COMMON}\s*\(\s*\))"), "replaces a common command with a function"),
    (_Test(_background), "starts a program in the background"),
    (_Test(_unclosed), "has quotes that do not close on this line (it goes on from or into another): read it whole"),
    # last: a line that only fetches is said as such when nothing more particular (eval of it, a pipe to a shell) is
    (_Test(lambda line: _fetches(line) == "fetch"), "fetches from the network"),
]
PAM_SYSTEM_FOLDERS = ("/lib/security/", "/lib64/security/", "/usr/lib/security/", "/usr/lib64/security/",
                      "/lib/x86_64-linux-gnu/security/", "/usr/lib/x86_64-linux-gnu/security/",
                      "/lib/aarch64-linux-gnu/security/", "/usr/lib/aarch64-linux-gnu/security/")


def _iso(ns) -> str | None:

    if ns is None:
        return None
    try:
        when = bounded.utc(int(ns) // 1_000_000_000)
    except (ValueError, OverflowError, OSError):
        return None
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


class Reader:
    def __init__(self, volume, disk, index):
        self.volume, self.disk, self.index = volume, disk, index
        self.notes = Notes()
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
            return unixtext.text(b"".join(files.stream(self.volume, self.disk, row))[:MAX_FILE])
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
                          "modified": _iso(row["mtime"]),
                          # the inode's change time too: harder to set than the modified time, which touch and a
                          # copy keep as they please (the MCP server's round r1217: persistence without ctime)
                          "changed": _iso(row["ctime"]), "note": fields.pop("note", None)})


def _cron(reader: Reader, row, user: str | None, scope: str, note: str | None = None) -> None:
    """A crontab's jobs. With `user` None the lines carry a USER field (/etc/crontab, /etc/cron.d). Only a line
    whose five time fields are cron's (or an @word) is a job: any other line is left out."""
    text = reader.text(row)
    for number, raw in enumerate(unixtext.lines(text or ""), 1):
        line = raw.strip()[:MAX_LINE]
        if not line or line.startswith("#"):
            continue
        setting = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*(.*)$", line)
        if setting:
            # an environment setting for the jobs below: the usual ones are passed by, but one that changes what
            # runs (another SHELL, LD_PRELOAD, BASH_ENV) is a row
            name, value = setting[1], setting[2].strip("\"'")
            if name not in CRON_ENV_USUAL and not (name == "SHELL" and value in ("/bin/sh", "/bin/bash")):
                reader.add(row, "cron setting", scope=scope, user=user, label=name, program=value[:1000],
                           line=number, note="an environment setting for the jobs of this crontab")
            continue
        found = CRON_LINE.match(line)
        if not found:
            # never left out silently: a form this reader does not know may still be one some cron runs (the
            # commit security review of a7425e4)
            reader.add(row, "cron job", scope=scope, user=user, program=line[:1000], line=number,
                       note="not in a cron form this reader knows (five time fields or @word, then the command): "
                            "the line as written")
            continue
        rest, who = found["rest"], user
        if user is None:
            parts = rest.split(None, 1)             # USER, then the command, split at the first space or tab
            if len(parts) < 2:
                reader.add(row, "cron job", scope=scope, schedule=" ".join(found["when"].split()),
                           program=rest[:1000], line=number,
                           note="no USER field before the command, which a system crontab has: the line as written")
                continue
            who, rest = parts[0], parts[1].strip()
        reader.add(row, "cron job", scope=scope, user=who[:64] or None, schedule=" ".join(found["when"].split()),
                   program=rest[:1000], line=number, note=note)


def _anacron(reader: Reader, row) -> None:
    for number, raw in enumerate(unixtext.lines(reader.text(row) or ""), 1):
        words = raw.split("#", 1)[0].split(None, 3)
        if len(words) == 4 and (words[0].isdigit() or words[0].startswith("@")) and words[1].isdigit():
            reader.add(row, "anacron job", user="root", label=words[2][:200], program=words[3][:1000],
                       schedule=f"every {words[0]} day(s), {words[1]} min after start", line=number)


def unit_settings(text: str) -> tuple[list[str], str | None, list[str]]:
    """(the Exec lines, User, WantedBy and RequiredBy) of a unit file or a drop-in. A line ending in a backslash
    goes on in the next (systemd.syntax); ExecStart's lines are given as they are, the other Exec settings with
    their name (ExecStop=...)."""
    runs, runs_as, wanted, held, more = [], None, [], "", 0
    lines = unixtext.systemd_lines(text)
    for number, raw in enumerate(lines + [""]):         # (one more turn, so a line continued to the file's end is
        last = number == len(lines)                     # still read: it was dropped, the second review of 2026-11-12)
        if not last and raw.lstrip().startswith(("#", ";")):
            continue        # a comment, inside a continued line too (systemd.syntax): it never begins or ends one
        if not last and raw.rstrip().endswith("\\") and len(held) < MAX_LINE:
            held += raw.rstrip()[:-1] + " "
            continue
        line, held = (held + raw).strip(), ""
        key, eq, value = line.partition("=")
        key, value = key.strip(), " ".join(value.split())
        if not eq:
            continue
        if key.startswith("Exec") and value:            # every Exec setting (ExecCondition, ...)
            if len(runs) < MAX_EXEC_LINES:
                runs.append(value[:600] if key == "ExecStart" else f"{key}={value[:600]}")
            else:
                more += 1
        elif key == "User":
            runs_as = value[:64]
        elif key in ("WantedBy", "RequiredBy") and len(wanted) < 8:
            wanted.append(value[:200])
    if more:        # never cut unsaid: the line that matters can be the last
        runs.append(f"({more} more Exec line(s) not shown: read the file with cat)")
    return runs, runs_as, wanted


def _systemd(reader: Reader, folders: list[str], scope: str, user: str | None) -> None:
    """The units of `folders`, the first being where an administrator's (and the enabling links) are. A unit is
    enabled when any of the folders has a link to it in a .wants or .requires folder."""
    listings = [(folder, reader.children(folder)) for folder in folders]
    enabled: dict = {}          # unit name -> the .wants/.requires folders linking to it
    links = []
    for _, entries in listings:
        for entry in entries:
            if entry["kind"] == "dir" and entry["name"].endswith((".wants", ".requires")):
                for link in reader.children(entry["path"]):
                    enabled.setdefault(link["name"], []).append(entry["name"])
                    links.append((link, entry["name"]))
    listed = set()

    def state(name):
        where = enabled.get(name)
        if where:
            return "enabled (linked from " + ", ".join(dict.fromkeys(where[:4])) + ")"
        return "not enabled (no link in a .wants folder)" if name.endswith((".service", ".timer", ".socket")) else None

    for n, (folder, entries) in enumerate(listings):
        here = scope if n == 0 else "package"
        for entry in entries:
            name = entry["name"]
            if entry["kind"] == "file" and name.endswith((".service", ".timer", ".socket", ".path", ".mount")):
                text = reader.text(entry)
                if text is None:
                    continue
                runs, runs_as, wanted = unit_settings(text)
                listed.add(name)
                reader.add(entry, "systemd unit", scope=here, user=user or runs_as, label=name,
                           program=" ; ".join(runs) or None, schedule=", ".join(wanted) or None, disabled=state(name))
            elif entry["kind"] == "symlink" and name.endswith((".service", ".timer", ".socket")):
                masked = entry["link"] == "/dev/null"
                listed.add(name)
                reader.add(entry, "systemd unit", scope=here, user=user, label=name,
                           disabled="masked (a link to /dev/null)" if masked else state(name),
                           note=None if masked else f"a link to {entry['link']}: the unit file is there, not read")
            elif entry["kind"] == "dir" and name.endswith(".d"):
                # drop-ins: settings added to the unit of that name, a place to add a command to a package's unit
                for part in reader.children(entry["path"]):
                    if not part["name"].endswith(".conf") or part["kind"] not in ("file", "symlink"):
                        continue
                    if part["kind"] == "symlink":
                        reader.add(part, "systemd drop-in", scope=here, user=user, label=name[:-2],
                                   note=f"a link to {part['link']}: the settings are there, not read")
                        continue
                    text = reader.text(part)
                    if text is None:
                        continue
                    runs, runs_as, wanted = unit_settings(text)
                    reader.add(part, "systemd drop-in", scope=here, user=user or runs_as, label=name[:-2],
                               program=" ; ".join(runs) or None, schedule=", ".join(wanted) or None,
                               note="settings added to the unit of that name" + (
                                   "" if runs else "; no Exec line in it"))
    for link, where in links:   # enabled units whose file is not among those listed (a package's, without --all)
        if link["name"] not in listed:
            listed.add(link["name"])
            # The unit an enabled link names is read where it lies, a package's included: these are the units the
            # system starts (the MCP server's round r1212: "not read here" for every unit in /lib read as a gap)
            target = posixpath.normpath(posixpath.join(posixpath.dirname(link["path"]), link["link"])) \
                if link["link"] else None
            unit = reader.live(target) if target else None
            text = reader.text(unit) if unit is not None and unit["kind"] == "file" else None
            if text is not None:
                # The row is the link's (its path and times: when the unit was enabled), the settings the file's.
                # Scope package only for a file in the packages' unit folders: a link can point anywhere (the
                # commit security review of 1c587398: a link to /tmp/evil.service read as a package's unit)
                runs, runs_as, wanted = unit_settings(text)
                vendor = target.startswith(VENDOR_UNIT_FOLDERS)
                reader.add(link, "systemd unit", scope="package" if vendor else scope, user=user or runs_as,
                           label=link["name"], program=" ; ".join(runs) or None, schedule=", ".join(wanted) or None,
                           disabled=state(link["name"]),
                           note=f"the unit file is {target}, read" + (
                               "" if vendor else "; outside the packages' unit folders (/lib/systemd/system, "
                                                 "/usr/lib/systemd/system): look at it"))
                continue
            reader.add(link, "systemd unit", scope=scope, user=user, label=link["name"],
                       disabled=state(link["name"]),
                       note=(f"the unit file is {link['link']}: " + ("not on this volume" if unit is None else
                                                                     "not a file read here")) if link["link"] else None)


VENDOR_UNIT_FOLDERS = ("/lib/systemd/system/", "/usr/lib/systemd/system/")


def _init(reader: Reader) -> None:
    started: dict = {}          # script name -> the runlevels with an S link
    direct = []                 # S entries of rcN.d that are not links to an init.d script
    for base in ("/etc", "/etc/rc.d"):
        for level in "S0123456":
            for link in reader.children(f"{base}/rc{level}.d"):
                found = re.match(r"^S\d\d(.+)$", link["name"])
                if not found:
                    continue
                target = link["link"] or ""
                if link["kind"] == "symlink" and re.match(
                        r"^(?:\.\./init\.d|/etc/init\.d|/etc/rc\.d/init\.d|\.\./\.\./init\.d)/[^/]+$", target):
                    started.setdefault(target.rsplit("/", 1)[-1], set()).add(level)
                else:
                    direct.append((link, level))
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
    for row, level in direct:   # run at boot from rcN.d itself: a file put there, or a link to a script elsewhere
        if row["kind"] not in ("file", "symlink"):
            continue
        reader.add(row, "init script", label=row["name"], program=row["link"] or row["path"],
                   schedule=f"runlevel {level}",
                   note=("a link to a script outside init.d" if row["kind"] == "symlink" else
                         "a file in rcN.d itself, not a link to an init.d script") + ": run at boot all the same")
    for row in reader.children("/etc/init"):            # upstart
        if row["kind"] != "file" or not row["name"].endswith(".conf"):
            continue
        # a line at a time, each stripped and matched from its start: "^\s*" over a file of newlines tried every
        # line from every line (the commit security review of d0478a2)
        runs, on = [], None
        script = manual = False
        for raw in unixtext.lines(reader.text(row) or ""):
            line = raw.strip()[:MAX_LINE]
            words = line.split(None, 2)
            if words[:1] == ["exec"] and len(words) > 1 and len(runs) < 8:
                runs.append(line[4:].strip()[:600])
            elif len(words) == 3 and words[0] in ("pre-start", "post-start", "pre-stop", "post-stop") and \
                    words[1] == "exec" and len(runs) < 8:
                runs.append(f"{words[0]}: {words[2][:600]}")
            elif on is None and line.startswith("start on "):
                on = line[9:].strip()[:300]
            elif line == "script" or line.endswith(" script"):
                script = True
            elif line == "manual":
                manual = True
        reader.add(row, "upstart job", label=row["name"][:-5],
                   program=" ; ".join(runs) or ("(a script block)" if script else None),
                   schedule=("start on " + on) if on else None, disabled="manual" if manual else None,
                   note="it also has script blocks: read the file with cat" if script and runs else None)


WEB_ROOTS = ("/var/www", "/srv/www", "/srv/http", "/usr/share/nginx/html")
WEB_CONFIGS = ("/etc/apache2/apache2.conf", "/etc/apache2/sites-enabled", "/etc/apache2/conf-enabled",
               "/etc/httpd/conf/httpd.conf", "/etc/httpd/conf.d", "/etc/nginx/nginx.conf", "/etc/nginx/sites-enabled",
               "/etc/nginx/conf.d")
WEB_SCRIPT_EXTENSIONS = ("php", "php3", "php4", "php5", "php7", "phtml", "pht", "phps", "phar", "inc", "shtml", "cfm",
                         "jsp", "jspx", "asp", "aspx", "cgi", "pl", "py", "sh")
# files that change what the server runs (an AddHandler for .jpg, auto_prepend_file): always listed
WEB_CONTROL_FILES = (".htaccess", ".user.ini")
MAX_WEB_SCRIPTS = 25            # listed per root, the most recently changed first; the rest counted
MAX_WEB_ROOTS = 32
WEB_ROOT_LINE = re.compile(r"^\s*(?:DocumentRoot|root)\s+[\"']?(/[^\s\"';]+)", re.IGNORECASE)


def _folder(reader: Reader, path: str, depth: int = 8):
    """The live folder `path` is, through links (each step's own folder too), or None."""
    import posixpath

    seen = reader.live(path)
    for _ in range(depth):
        if seen is None or seen["kind"] != "symlink":
            break
        link = seen["link"] if "link" in seen.keys() else None
        if not link:
            return None
        seen = reader.live(posixpath.normpath(link if link.startswith("/") else
                                              posixpath.join(posixpath.dirname(seen["path"]), link)))
    return seen if seen is not None and seen["kind"] == "dir" else None


MAX_WEB_NAMED = 4 * MAX_WEB_ROOTS      # roots the configuration names, looked at; past it, counted in a note
MAX_WEB_LINKS = 200                   # links to other folders followed under each root
MAX_WEB_LINKS_SEEN = 10 * MAX_WEB_LINKS   # links under each root looked at for one
MAX_WEB_LINKS_ALL = 4 * MAX_WEB_LINKS_SEEN  # links looked at under all the roots together


def _parents(path: str):
    """Every folder above `path`, not "/" (for a check up its parents in a set, not against each root)."""
    while True:
        path = path.rsplit("/", 1)[0]
        if not path:
            return
        yield path


def _web_scripts(reader: Reader) -> None:
    """Script files under the web roots, the most recently changed first: a web shell is a script the server runs on
    request, so persistence that cron and systemd do not show (the MCP server's round r1220: a root-owned PHP web
    shell under the DocumentRoot was not flagged). Its roots: the usual ones, and each DocumentRoot (Apache) and root
    (nginx) the enabled configuration names, read through links (Debian's sites-enabled are links, and the folder
    itself can be one), a linked root followed to its folder, and a link under a root that leads to a folder taken as
    a root too. A script extension anywhere in the name counts (shell.php.jpg runs as PHP where Apache maps .php by
    AddHandler), and .htaccess and .user.ini are always listed: they change what the server runs."""
    escape = lambda text: text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")  # noqa: E731
    roots: dict = {}            # folder path -> the path that named it: each a live folder through links, not "/"
    skipped: list = []

    def take(path: str, said: str | None = None) -> None:
        """Each path checked as it is named, so a non-folder or a repeat takes no place under the cap (the third
        commit review)."""
        folder = _folder(reader, path) if path != "/" else None
        if folder is None or folder["path"] == "/" or folder["path"] in roots:
            return
        if len(roots) >= MAX_WEB_NAMED:
            skipped.append(folder["path"])
            return
        roots[folder["path"]] = said or path

    for path in WEB_ROOTS:
        take(path)
    for config in WEB_CONFIGS:
        folder = _folder(reader, config)
        rows = reader.children(folder["path"]) if folder is not None else [reader.live(config)]
        for each in rows:
            each, _ = _followed(reader, each) if each is not None else (None, None)
            for raw in unixtext.lines(reader.text(each) or ""):
                found = WEB_ROOT_LINE.match(raw)
                if found:
                    take(found.group(1).rstrip("/") or "/")
    configured = list(roots)
    # the outermost of the configured and usual roots (/var/www/html under /var/www counted once): sorted, each
    # against the last kept
    outer: list = []
    for root in sorted(configured):
        if not outer or not root.startswith(outer[-1] + "/"):
            outer.append(root)
    # a link under a root that leads to a folder elsewhere: the server follows it (FollowSymLinks), so its folder is
    # searched too (the commit review: a linked subfolder was not). Each root has its own budget of links; only a
    # folder outside every root counts, and one that holds a root (a link to /var) is not taken, so it cannot fold a
    # configured root into its own listing (the third commit review)
    unfollowed, cut, holders = [], [], []
    covered = set(outer)                                   # the roots, for a check up a path's parents
    ancestors = {p for r in outer for p in _parents(r)}    # every folder that holds a root
    seen_all = 0
    for root in list(outer):
        followed = seen = 0
        for row in reader.index.db.execute("SELECT path, link FROM entries WHERE deleted = 0 AND kind = 'symlink' AND "
                                           "path LIKE ? ESCAPE '\\' ORDER BY path LIMIT ?",
                                           (escape(root) + "/%", MAX_WEB_LINKS_SEEN)):
            seen += 1
            seen_all += 1
            folder = _folder(reader, row["path"])
            if folder is None or folder["path"] == "/":
                continue
            target = folder["path"]
            if target in covered or any(p in covered for p in _parents(target)):
                continue                                   # inside a root already searched
            if target in ancestors:
                # a link to a folder that holds a root (/var under /var/www): the server can serve that whole folder
                # through it. Not searched (it would fold the root into one listing), but never dropped: listed, with
                # what it leads to (the fourth commit review)
                holders.append((row, target))
                continue
            if followed >= MAX_WEB_LINKS:
                unfollowed.append(root)
                break
            followed += 1
            roots[target] = f"{row['path']}, a link under a web root"
            outer.append(target)
            covered.add(target)
            ancestors.update(_parents(target))
            if seen_all >= MAX_WEB_LINKS_ALL:
                break
        if seen >= MAX_WEB_LINKS_SEEN:
            cut.append(root)
        if seen_all >= MAX_WEB_LINKS_ALL:
            reader.notes.append(f"web roots: more than {MAX_WEB_LINKS_ALL} links under them in all; those past it, "
                                f"from {root} on, not looked at")
            break
    for row, target in holders:
        link = reader.live(row["path"])
        if link is not None:
            reader.add(link, "web script", program=row["path"],
                       note=(f"a link under a web root to {target}, a folder that holds a web root: the web server can "
                             f"serve all of {target} through it. Its scripts are not listed here: run find or yara "
                             f"over {target}"))
    if cut:
        reader.notes.append(f"web roots: more than {MAX_WEB_LINKS_SEEN} links under " + ", ".join(cut)
                            + ", the first by path looked at; links to other folders past them not followed")
    outer.sort()
    if skipped:
        reader.notes.append(f"web roots: more than {MAX_WEB_NAMED} folders named; not looked at: "
                            + ", ".join(skipped[:50]) + (f" and {len(skipped) - 50} more" if len(skipped) > 50 else ""))
    if unfollowed:
        reader.notes.append(f"web roots: more than {MAX_WEB_LINKS} links to other folders under "
                            + ", ".join(unfollowed) + "; the rest not followed")
    names = " OR ".join(["lower(name) LIKE ? ESCAPE '\\'"] * (2 * len(WEB_SCRIPT_EXTENSIONS))
                        + ["lower(name) = ?"] * len(WEB_CONTROL_FILES))
    name_params = ([f"%.{e}" for e in WEB_SCRIPT_EXTENSIONS] + [f"%.{e}.%" for e in WEB_SCRIPT_EXTENSIONS]
                   + list(WEB_CONTROL_FILES))
    where = f"deleted = 0 AND kind IN ('file', 'symlink') AND path LIKE ? ESCAPE '\\' AND ({names})"
    # counted first, so a root with none takes no place under the cap (a configuration naming many empty folders
    # cannot push the one with a web shell out); those past the cap all named
    counted = []
    for root in outer:
        total = reader.index.db.execute(f"SELECT count(*) FROM entries WHERE {where}",
                                        [escape(root) + "/%"] + name_params).fetchone()[0]
        if total:
            counted.append((root, total))
    if len(counted) > MAX_WEB_ROOTS:
        reader.notes.append(f"web roots: {len(counted)} hold scripts; the first {MAX_WEB_ROOTS} by path are listed, not "
                            + ", ".join(f"{root} ({total})" for root, total in counted[MAX_WEB_ROOTS:]))
        counted = counted[:MAX_WEB_ROOTS]
    listed = []         # of every root, given newest change first: by root, a script changed on the day of an intrusion
    #                     came after 25 untouched ones of a root earlier by path (the MCP server's round r1225)
    for root, total in counted:
        rows = list(reader.index.db.execute(f"SELECT * FROM entries WHERE {where} ORDER BY coalesce(ctime, mtime) "
                                            f"DESC, path LIMIT ?", [escape(root) + "/%"] + name_params
                                            + [MAX_WEB_SCRIPTS]))
        shown = root if roots[root] == root else f"{root} (named {roots[root]})"
        said = (f"a script under the web root {shown}, run by the web server on request: where a web shell lands. "
                f"{total} such file(s) there; the {len(rows)} most recently changed (by the inode's change time) are "
                f"listed: look at those changed at the time of an intrusion, and read them, or run yara over the root")
        for row in rows:
            note = said
            if row["name"].lower() in WEB_CONTROL_FILES:
                note = ("it changes what the web server runs under its folder (a handler for another extension, a "
                        "file run before every script): read it. " + said)
            elif row["kind"] == "symlink":
                note = f"a link to {row['link'] or 'a target not recorded'}. " + said
            listed.append((row, note))
    listed.sort(key=lambda item: item[0]["path"])
    listed.sort(key=lambda item: (item[0]["ctime"] if item[0]["ctime"] is not None else item[0]["mtime"]) or 0,
                reverse=True)
    for row, note in listed:
        reader.add(row, "web script", program=row["path"], note=note)


def _rc_local(reader: Reader) -> None:
    for path in ("/etc/rc.local", "/etc/rc.d/rc.local"):
        row = reader.live(path)
        for number, raw in enumerate(unixtext.lines(reader.text(row) or ""), 1):
            line = raw.strip()
            if not line or line.startswith("#") or re.fullmatch(r"exit[ \t]+0", line):
                continue
            reader.add(row, "rc.local command", user="root", program=line[:1000], line=number)


def _preload(reader: Reader) -> None:
    row = reader.live("/etc/ld.so.preload")
    for number, raw in enumerate(unixtext.lines(reader.text(row) or ""), 1):
        for library in raw.split("#", 1)[0].replace(":", " ").split():
            reader.add(row, "ld.so preload", program=library[:1000], line=number,
                       note="loaded into every program the system starts: seldom used, and a known place for a "
                            "rootkit's library")


def _shell_file(reader: Reader, row, scope: str, user: str | None) -> None:
    """A shell start file: a row for the file, and one for each line SHELL_NOTABLE names."""
    if row is None or row["kind"] not in ("file", "symlink"):
        return
    target, link_note = _followed(reader, row)
    reader.add(row, "shell start file", scope=scope, user=user, label=row["name"],
                note="runs when a shell starts (or, for .bash_logout, ends): its times are where to look first"
                + (f"; {link_note}" if link_note else ""))
    for number, raw in enumerate(unixtext.lines(reader.text(target) or ""), 1):
        line = raw.strip()[:MAX_LINE]
        if not line or line.startswith("#"):
            continue
        for pattern, meaning in SHELL_NOTABLE:
            if pattern.search(line):
                reader.add(row, "shell start line", scope=scope, user=user, program=line[:1000], line=number,
                           note=f"{meaning}: seldom needed in a shell start file")
                break


def _followed(reader: Reader, row, depth: int = 8):
    """(the file a link leads to inside the image, what to say of it): a start file or PAM file that is a link is read
    through it, never skipped (the commit review: a link's text was not read at all)."""
    import posixpath

    seen = row
    for _ in range(depth):
        if seen is None or seen["kind"] != "symlink":
            break
        link = seen["link"] if "link" in seen.keys() else None
        if not link:
            return None, "a link whose target is not recorded: its text was not read"
        where = posixpath.normpath(link if link.startswith("/") else posixpath.join(posixpath.dirname(seen["path"]), link))
        seen = reader.live(where)
    if seen is None or seen["kind"] != "file":
        return None, "a link whose target is not a file on this volume: its text was not read"
    return seen, (f"a link to {seen['path']}, read through it" if seen is not row else None)


def _shell(reader: Reader) -> None:
    for path in SHELL_SYSTEM:
        _shell_file(reader, reader.live(path), "system", None)
    for row in reader.children("/etc/profile.d")[:MAX_FOLDER]:
        _shell_file(reader, row, "system", None)


def _pam(reader: Reader) -> None:
    """The PAM lines that run a program, load a module from outside the system's folders, or let every
    authentication through."""
    for row in reader.children("/etc/pam.d")[:MAX_FOLDER]:
        if row["kind"] not in ("file", "symlink"):
            continue
        target, link_note = _followed(reader, row)
        if target is None:
            reader.add(row, "PAM line", label=row["name"], note=link_note)
            continue
        seen_auth = False
        for number, raw in enumerate(unixtext.lines(reader.text(target) or ""), 1):
            line = raw.split("#", 1)[0].strip()[:MAX_LINE]
            words = line.split()
            if len(words) < 3 or words[0].lstrip("-").lower() not in ("auth", "account", "password", "session"):
                continue
            words[0] = words[0].lower()      # PAM reads the type in any case (the commit review of 66d66969)
            if words[1].startswith("["):         # [key=value ...], which can span words
                closing = next((k for k in range(1, len(words)) if words[k].endswith("]")), None)
                if closing is None or closing + 1 >= len(words):
                    continue
                control = " ".join(words[1:closing + 1]).lower()
                module = words[closing + 1]
            else:
                control, module = words[1].lower(), words[2]
            import posixpath

            name = module.rsplit("/", 1)[-1]
            why = None
            normal = posixpath.normpath(module) if module.startswith("/") else None
            if name in ("pam_exec.so", "pam_script.so"):
                why = "runs a program at this step of logging in"
            elif ".." in module.split("/") or (not module.startswith("/") and "/" in module):
                why = "loads a module by a path that climbs out of, or is relative to, the module folders"
            elif normal is not None and not (normal + "/").startswith(PAM_SYSTEM_FOLDERS) and \
                    not normal.startswith(PAM_SYSTEM_FOLDERS):
                why = "loads a module by its full path, from outside the system's module folders"
            elif name == "pam_permit.so" and words[0].lstrip("-") == "auth" and (
                    control == "sufficient" or not seen_auth
                    or re.search(r"\b(?:success|default)=(?:done|ok|\d+)\b", control)):
                # Debian's stock common-auth ends its stack with `auth required pam_permit.so`, after pam_unix
                # and pam_deny have decided: that one is not flagged. Sufficient, done-on-success, or first in the
                # stack, it lets the step pass whatever is typed
                why = "pam_permit in an auth stack lets the step pass whatever is typed"
            if why:
                reader.add(row, "PAM line", label=row["name"], program=line[:1000], line=number, note=why)
            if words[0].lstrip("-") == "auth":
                seen_auth = True


def key_fingerprint(blob: str) -> str | None:
    """SHA256:... of a public key's base64 body, as `ssh-keygen -l` prints it; None when it is not base64."""
    try:
        raw = base64.b64decode(blob, validate=True)
    except Exception:
        return None
    return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")


def key_line(line: str) -> tuple[str | None, str, str | None, str | None] | None:
    """(options, key type, key body, comment) of an authorized_keys line, as sshd reads it: the key type is the
    first word outside double quotes that is one (an option's value can hold a key type's name, and spaces, inside
    quotes: command="ssh-rsa ..."), the options are what comes before it; None when no key type is found."""
    words, word, quoted, at = [], "", False, 0
    line = line[:MAX_KEY_LINE]
    while at < len(line):
        c = line[at]
        if c == "\\" and quoted and at + 1 < len(line) and line[at + 1] == '"':
            word += '\\"'
            at += 2
            continue
        if c == '"':
            quoted = not quoted
            word += c
        elif c in " \t" and not quoted:
            if word:
                words.append(word)
            word = ""
        else:
            word += c
        at += 1
    if word:
        words.append(word)
    for n, w in enumerate(words[:2]):           # options are one word (commas join them): the type is first or second
        if w in KEY_TYPES or w in CERT_TYPES or n + 1 < len(words) and _names_itself(w, words[n + 1]):
            if n + 1 >= len(words):
                return None
            return " ".join(words[:n]) or None, w, words[n + 1], " ".join(words[n + 2:]) or None
    return None


def _names_itself(word: str, blob: str) -> bool:
    """Whether `blob` is a public key whose own type string is `word`: SSH's key format begins with its type, so a key
    type this reader does not list (a newer or a post-quantum one) is still known for a key, without guessing names."""
    if not 0 < len(word) <= MAX_KEY_TYPE or not word.isascii() or not word.isprintable():
        return False
    try:
        raw = base64.b64decode(blob[:-(-(len(word) + 8) // 3) * 4], validate=False)    # whole 4-character groups
    except Exception:
        return False
    return len(raw) >= 4 + len(word) and int.from_bytes(raw[:4], "big") == len(word) and \
        raw[4:4 + len(word)] == word.encode()


def _outside_quotes(options: str) -> str:
    """The options with every double-quoted value blanked: a word inside command="..." is not an option. Inside quotes
    \\" is a quote of the value, not its end, as sshd reads it (and key_line): else command="x\\"",cert-authority would
    hide a real cert-authority, and command="x\\",cert-authority" show a false one (the commit review of cac1a773)."""
    out, quoted, at = [], False, 0
    while at < len(options):
        c = options[at]
        if quoted and c == "\\" and at + 1 < len(options) and options[at + 1] == '"':
            out.append("  ")
            at += 2
            continue
        if c == '"':
            quoted = not quoted
            out.append(c)
        else:
            out.append(" " if quoted else c)
        at += 1
    return "".join(out)


def _keys(reader: Reader, home: str, user: str) -> None:
    for name in ("authorized_keys", "authorized_keys2"):
        row = reader.live(f"{home}/.ssh/{name}")
        for number, raw in enumerate(unixtext.lines(reader.text(row) or ""), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            found = key_line(line)
            if found is None:
                reader.add(row, "authorized key", scope="user", user=user, line=number,
                           note="not in a known form (no key type this reader knows where sshd looks for one)")
                continue
            options, kind, blob, comment = found
            authority = bool(options) and "cert-authority" in [o.strip().lower() for o in
                                                               _outside_quotes(options).split(",")]
            note = ("a certificate authority: any OpenSSH certificate it signed for this user's names may log in as "
                    "this user without its password" if authority else "may log in as this user without its password")
            if kind in CERT_TYPES:
                note += "; an OpenSSH certificate, not a bare key"
            elif kind not in KEY_TYPES:
                note += (f"; key type {kind!r} is not one this reader lists (its key names the same type): a newer "
                         f"or post-quantum type, or one a modified sshd accepts")
            reader.add(row, "authorized key", scope="user", user=user, line=number,
                       label=comment[:200] if comment else None,
                       program=f"{kind} {key_fingerprint(blob) or '(key not base64)'}",
                       schedule=options[:500] if options else None,   # command="...", from="...", no-pty
                       note=note + ("; restricted by its options" if options and not authority else ""))


def _homes(reader: Reader) -> list[tuple[str, str]]:
    """(home folder, user) of root, every /home folder, and every account of /etc/passwd whose home is elsewhere
    (a service account's: /var/www, /var/lib/postgresql)."""
    homes = {"/root": "root"}
    for row in reader.children("/home"):
        if row["kind"] == "dir":
            homes.setdefault(row["path"], row["name"])
    for raw in unixtext.lines(reader.text(reader.live("/etc/passwd")) or "")[:100_000]:
        fields = raw.split(":")
        if len(fields) >= 6 and fields[5].startswith("/") and fields[5] != "/nonexistent" and len(homes) < 5000:
            homes.setdefault(fields[5].rstrip("/"), fields[0][:64])     # a home of / is "" here: /.ssh
    return list(homes.items())


# Where a distribution keeps its own setuid and setgid programs (passwd, sudo, su, mount, ping, ...): a file directly
# in one of the first folders, or at any depth under the second (its helpers: /usr/lib/openssh/ssh-keysign,
# /usr/lib/dbus-1.0/dbus-daemon-launch-helper). /usr/local is the administrator's, not the distribution's: flagged
# (the commit review of bfaef56f).
SYSTEM_PROGRAM_DIRS = ("/bin", "/sbin", "/usr/bin", "/usr/sbin")
SYSTEM_LIBRARY_DIRS = ("/usr/lib/", "/usr/lib64/", "/usr/libexec/", "/lib/", "/lib64/", "/snap/")


def _system_program(path: str) -> bool:
    return path.rsplit("/", 1)[0] in SYSTEM_PROGRAM_DIRS or path.startswith(SYSTEM_LIBRARY_DIRS)
MAX_SETUID = 5000         # setuid and setgid files listed, at most


def _setuid(reader: Reader) -> None:
    """Every live setuid or setgid file the index has (its POSIX mode: index.UNIX_READER 2, the owner's decision of
    2026-12-06), each said, whatever its folder: a program the system runs with its owner's rights is a known way to
    keep root. Those outside the folders distributions keep theirs in are flagged, not the only ones listed (a name
    and a folder are the writer's to choose)."""
    from . import cli, linuxusers

    fs_type = getattr(reader.volume, "fs_type", None)
    if fs_type not in cli.POSIX_MODE_FS:
        # its attributes are no POSIX mode: on NTFS 0x400 (reparse) and 0x800 (compressed) read as setuid and setgid
        # (the engineering review's D-426)
        reader.notes.remark(f"setuid and setgid files not looked for: {fs_type or 'this file system'} keeps no "
                            f"POSIX modes")
        return
    names = {}
    text = reader.text(reader.live("/etc/passwd"))
    for user in linuxusers.parse_passwd(text, []) if text else ():
        if user.get("uid") is not None:
            names.setdefault(user["uid"], user["name"])
    # the unusual ones first, so files flooding the system folders cannot push one past the cap (the commit review of
    # bfaef56f); counted apart, so the note says how many there are whatever the cap leaves out
    # exactly as _system_program decides: = and a prefix by substr are case-sensitive, where LIKE is not (the commit
    # review of 583a1473: /USR/LIB/x sorted with the system files, so a flood could still push it out)
    system = " OR ".join(["parent_path = ?"] * len(SYSTEM_PROGRAM_DIRS)
                         + ["substr(path, 1, ?) = ?"] * len(SYSTEM_LIBRARY_DIRS))
    args = [*SYSTEM_PROGRAM_DIRS, *(x for d in SYSTEM_LIBRARY_DIRS for x in (len(d), d))]
    where = "deleted = 0 AND kind = 'file' AND attributes IS NOT NULL AND (attributes & 3072) != 0"
    rows = list(reader.index.db.execute(
        f"SELECT * FROM entries WHERE {where} ORDER BY CASE WHEN ({system}) THEN 1 ELSE 0 END, path LIMIT ?",
        (*args, MAX_SETUID + 1)))
    if len(rows) > MAX_SETUID:
        unusual_count = reader.index.db.execute(f"SELECT COUNT(*) FROM entries WHERE {where} AND NOT ({system})",
                                                args).fetchone()[0]
        reader.notes.append(f"more than {MAX_SETUID} setuid or setgid files: {MAX_SETUID} are listed, those outside "
                            f"the system program folders first ({unusual_count} of them)")
    for row in rows[:MAX_SETUID]:
        mode = row["attributes"]
        if not isinstance(mode, int):
            continue
        try:
            ids = json.loads(row["ntfs"] or "{}")
        except ValueError:
            ids = {}
        uid = ids.get("uid") if isinstance(ids, dict) else None
        owner = (names.get(uid) or str(uid)) if isinstance(uid, int) else None
        bits = " and ".join(b for b, on in (("setuid", mode & 0o4000), ("setgid", mode & 0o2000)) if on)
        unusual = not _system_program(row["path"])
        note = f"mode {mode_text(mode)} ({mode & 0o7777:04o})" + (
            f"; runs as its owner{f' ({owner})' if owner else ''}" if mode & 0o4000 else "") + (
            "; outside the folders a distribution keeps its own in: seldom, and a known way to keep root"
            if unusual else "")
        reader.add(row, f"{bits} file", user=owner, label=row["name"], program=row["path"], note=note)


MAX_CAPABLE_READ = 200_000      # executable files whose attributes are looked at
MAX_CAPABLE = 5000              # of those with a capability, listed at most
# Each lets a program give itself, or whoever runs it, the rest of root's rights: take uid 0, write any file, set another
# program's capabilities or setuid bit, change a process or the kernel (capabilities(7))
LIKE_ROOT = frozenset("cap_setuid cap_dac_override cap_chown cap_fowner cap_setfcap cap_sys_admin cap_sys_ptrace "
                      "cap_sys_module cap_sys_rawio cap_mknod".split())


def _capabilities(reader: Reader) -> None:
    """Every live executable file with file capabilities (the extended attribute security.capability): it does part of what
    root may for whoever runs it, and has no setuid bit. Read from each file's inode, as the index does not keep it."""
    from . import xattrs

    fs_type = getattr(reader.volume, "fs_type", None)
    if fs_type not in xattrs.READ_ON:
        reader.notes.remark(f"programs with file capabilities not looked for: cdexp reads those of ext, XFS, Btrfs, F2FS and EROFS, not of "
                            f"{fs_type or 'this file system'}")
        return
    many = xattrs.Pass(reader.volume, "security.capability")
    system = " OR ".join(["parent_path = ?"] * len(SYSTEM_PROGRAM_DIRS)
                         + ["substr(path, 1, ?) = ?"] * len(SYSTEM_LIBRARY_DIRS))
    args = [*SYSTEM_PROGRAM_DIRS, *(x for d in SYSTEM_LIBRARY_DIRS for x in (len(d), d))]
    where = "deleted = 0 AND kind = 'file' AND ref IS NOT NULL AND (attributes & 73) != 0"
    # as _setuid: those outside the system's folders first, so files put into those cannot push one past the cap
    found = list(reader.index.db.execute(
        f"SELECT ref, MIN(CASE WHEN ({system}) THEN 1 ELSE 0 END) AS usual FROM entries WHERE {where} GROUP BY ref "
        "ORDER BY usual, ref LIMIT ?", (*args, MAX_CAPABLE_READ + 1)))
    if len(found) > MAX_CAPABLE_READ:
        reader.notes.append(f"more than {MAX_CAPABLE_READ} executable files: file capabilities were looked for in "
                            f"{MAX_CAPABLE_READ}, those outside the system program folders first")
        found = found[:MAX_CAPABLE_READ]
    unread, first, listed, more = 0, None, 0, 0
    for looked, (ref, _) in enumerate(found):
        if many.left <= 0:
            reader.notes.append(f"file capabilities: {xattrs.PASS_READ >> 20} MiB read, the most for all files "
                                f"together: {len(found) - looked} of {len(found)} executable files were not looked at (those "
                                "outside the system program folders were taken first)")
            found = found[:looked]
            break
        value, problems = xattrs.of_entry(reader.volume, ref, many)
        if not value and not problems:
            continue
        rows = list(reader.index.db.execute(f"SELECT * FROM entries WHERE {where} AND ref = ? ORDER BY path", (ref,)))
        if problems:
            unread += 1
            first = first or f"{rows[0]['path']}: {problems[0]}"
        for attribute in value:
            said = xattrs.capabilities(attribute["value"] or b"")
            # those the program has when it runs: the inheritable ones count only for a user who has them already
            strong = sorted(LIKE_ROOT.intersection(*[[n for names, how in re.findall(r"(\S+)=(\w+)", said or "") if "p" in how
                                                      for n in names.split(",")]]))
            for row in rows:
                if listed >= MAX_CAPABLE:
                    more += 1
                    continue
                listed += 1
                reader.add(row, "file capabilities", label=row["name"], program=row["path"], note=(
                    f"{said}: part of root's rights for whoever runs it, with no setuid bit" if said else
                    "a security.capability value that is not in a form Linux takes (stat shows it)") + (
                    f"; {' and '.join(strong)} can be made into all of root's rights" if strong else "") + (
                    "" if _system_program(row["path"]) else
                    "; outside the folders a distribution keeps its own in: seldom, and a known way to keep root"))
    if more:
        reader.notes.append(f"more than {MAX_CAPABLE} files with file capabilities: {more} not listed")
    if unread:
        reader.notes.append(f"the extended attributes of {unread} executable file(s) were not read whole, so a capability "
                            f"of theirs can be missing: {bounded.short(first)}")
    reader.notes.remark(f"file capabilities: looked for in {len(found)} executable file(s), found in {listed + more}")


def find(volume, disk, index, every: bool = False) -> tuple[list[dict], list[str], bool]:
    """(rows, notes, whether a Linux root is here) for `persistence`."""
    reader = Reader(volume, disk, index)
    if all(reader.live(p) is None for p in ("/etc/passwd", "/etc/crontab", "/etc/init.d", "/etc/systemd",
                                            "/etc/fstab")):
        return [], [], False

    def part(what, run):
        try:
            run()
        except Exception as exc:     # a crafted file can fail anywhere: that place is a note, the others are read
            reader.notes.append(f"{what}: not read: {type(exc).__name__}: {str(exc)[:200]}")

    def cron():
        _cron(reader, reader.live("/etc/crontab"), None, "system")
        for row in reader.children("/etc/cron.d"):
            name = row["name"]
            if row["kind"] == "symlink":
                reader.add(row, "cron job", label=name, note=f"a link to {row['link']}: the crontab is there, not read")
            elif row["kind"] == "file" and not name.startswith((".", "#")):
                # which cron reads this image is not known, so a file either would skip is read, and says so
                debian, cronie = bool(CRON_D_DEBIAN.match(name)), not name.endswith(CRON_D_CRONIE_SKIPS)
                note = None if debian and cronie else (
                    "its name: " + ("Debian's cron does not run it (only letters, digits, _ and -)" if not debian else "")
                    + ("; " if not debian and not cronie else "")
                    + ("Red Hat's cronie does not run it (~, .rpmsave, .rpmorig, .rpmnew)" if not cronie else "")
                    + ("; Red Hat's cronie does" if not debian and cronie else "")
                    + ("; Debian's cron does" if debian and not cronie else ""))
                _cron(reader, row, None, "system", note)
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

    part("cron", cron)
    part("systemd units", lambda: _systemd(
        reader, ["/etc/systemd/system"] + (["/lib/systemd/system", "/usr/lib/systemd/system"] if every else []),
        "system", None))
    part("init scripts", lambda: _init(reader))
    part("rc.local", lambda: _rc_local(reader))
    part("ld.so.preload", lambda: _preload(reader))
    part("shell start files", lambda: _shell(reader))
    part("PAM", lambda: _pam(reader))
    part("setuid and setgid files", lambda: _setuid(reader))
    part("programs with file capabilities", lambda: _capabilities(reader))
    part("web roots' scripts", lambda: _web_scripts(reader))
    for home, user in _homes(reader):
        part(f"{home} shell start files", lambda home=home, user=user: [
            _shell_file(reader, reader.live(f"{home}/{name}"), "user", user) for name in SHELL_USER])
        part(f"{home}/.ssh", lambda home=home, user=user: _keys(reader, home, user))
        part(f"{home}/.config/systemd/user", lambda home=home, user=user: _systemd(
            reader, [f"{home}/.config/systemd/user"], "user", user))
    rows = [row for row in reader.rows if row is not None]
    # What was looked at, found or not: an absent file reads as checked, not as forgotten (the MCP server's round
    # r1212: "it doesn't say whether /etc/ld.so.preload and authorized_keys were checked and found absent")
    homes = list(_homes(reader))
    keyed = {row["user"] for row in rows if row.get("kind") == "authorized key"}
    keys = sum(1 for row in rows if row.get("kind") == "authorized key")
    reader.notes.remark(
        "checked: /etc/ld.so.preload " + ("present" if reader.live("/etc/ld.so.preload") is not None else "absent")
        + f"; authorized_keys: {keys} key(s) for {len(keyed)} of {len(homes)} home(s) (root's, /home's and those /etc/passwd names)"
        + "; systemd units: /etc/systemd/system and each enabled unit's file wherever it lies"
        + ("" if every else " (--all lists every package unit in /lib/systemd/system and /usr/lib/systemd/system, "
                            "enabled or not)"))
    reader.notes.remark(NOT_READ)
    return rows, reader.notes, True
