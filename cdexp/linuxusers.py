"""Linux accounts from /etc/passwd, /etc/shadow, /etc/group and /etc/sudoers, and the owner and mode of an ext inode.

From shadow only what the password field says about the password is kept: the hash algorithm (from its `$id$`
prefix), whether the account is locked (`!` or `*`) and whether the password is empty, with the day fields (last
change, minimum, maximum, warning, inactive, expiry). **The hash and its salt are never read into the output**, as
the SAM reader never reads Windows' hashes.

Sudoers: user specifications (who, on which hosts, as whom, which commands, NOPASSWD), User_Alias expansion, and the
`#include`, `@include`, `#includedir` and `@includedir` directives, followed to a fixed depth and file count.

Read from the evidence as files; nothing here writes.
"""

from __future__ import annotations

import bisect
import re
import stat as statmod
from datetime import date, timedelta

from . import accountlog
from . import bounded, unixtext
from . import files
from .names import mode_text

MAX_ETC_FILE = 4 << 20       # /etc/passwd, shadow, group, a sudoers file: larger is not read
MAX_ACCOUNTS = 100_000
MAX_SUDOERS_FILES = 64
MAX_INCLUDE_DEPTH = 8
MAX_SUDO_RULES = 10_000
MAX_ALIAS_MEMBERS = 10_000   # names one User_Alias expands to, at most
MAX_WORK = 1_000_000         # group memberships, rule-name pairs, account-rule pairs: each capped, with a note
ALGORITHMS = {"1": "md5crypt", "2": "bcrypt", "2a": "bcrypt", "2b": "bcrypt", "2x": "bcrypt", "2y": "bcrypt",
              "3": "NT hash", "5": "sha256crypt", "6": "sha512crypt", "7": "scrypt", "y": "yescrypt",
              "gy": "gost-yescrypt", "md5": "Sun md5crypt", "sha1": "sha1crypt (NetBSD)"}
_ID = re.compile(r"\$([A-Za-z0-9]{1,8})\$")
_DES = re.compile(r"[./0-9A-Za-z]{13}")
_BSDI = re.compile(r"_[./0-9A-Za-z]{19}")
NO_LOGIN_SHELLS = ("/nologin", "/false", "/sync", "/halt", "/shutdown")
EPOCH_DATE = date(1970, 1, 1)


# -- the files ------------------------------------------------------------------------------------------------------

def _lines(text: str):
    for number, line in enumerate(unixtext.lines(text), 1):
        if line.strip() and not line.lstrip().startswith("#"):
            yield number, line


def _int(text: str) -> int | None:
    text = text.strip()
    # ASCII digits only: str.isdigit accepts superscripts ("1²"), which int() refuses, and one such uid ended the read
    # of /etc/passwd (the engineering review's D-409)
    return int(text) if text.isascii() and text.isdigit() and len(text) <= 12 else None


def parse_passwd(text: str, notes: list[str]) -> list[dict]:
    users = []
    for number, line in _lines(text):
        fields = line.split(":")
        if len(fields) < 7:
            notes.append(f"passwd line {number}: {len(fields)} fields, not 7; skipped")
            continue
        if len(users) >= MAX_ACCOUNTS:
            notes.append(f"more than {MAX_ACCOUNTS} accounts; the rest not read")
            break
        name, password, uid, gid, gecos, home, shell = fields[:7]
        user = {"name": name, "uid": _int(uid), "gid": _int(gid), "gecos": gecos or None, "home": home or None,
                "shell": shell or None, "line": number}
        user["password"] = password_info(password, "passwd") if password not in ("x", "*x") else None
        users.append(user)
    return users


def password_info(field: str, source: str) -> dict:
    """What a password field says, without the hash: the algorithm, locked, empty. The field itself is not kept."""
    info = {"source": source, "algorithm": None, "locked": False, "empty": False, "set": True}
    rest = field
    if rest.startswith(("!", "*")):
        info["locked"] = True
        rest = rest.lstrip("!*")
    if field == "":
        info["empty"] = True        # no password: a login without one, where PAM allows it (nullok)
        info["set"] = False
        return info
    if rest == "":
        info["set"] = False         # "!" or "*" alone: never had a password, or one cannot be used
        return info
    found = _ID.match(rest)
    if found:
        ident = found.group(1)
        info["algorithm"] = ALGORITHMS.get(ident, f"unknown (${ident}$)")
    elif _DES.fullmatch(rest):
        info["algorithm"] = "DES crypt"
    elif _BSDI.fullmatch(rest):
        info["algorithm"] = "BSDi extended DES"
    else:
        info["algorithm"] = "unrecognized"
    return info


def _day(text: str) -> str | None:
    days = _int(text)
    if days is None:
        return None
    try:
        return (EPOCH_DATE + timedelta(days=days)).isoformat()
    except OverflowError:
        return f"(out of range: day {days})"


def parse_shadow(text: str, notes: list[str]) -> dict[str, dict]:
    """name -> what shadow says of the account's password, never the hash."""
    found = {}
    for number, line in _lines(text):
        fields = line.split(":")
        if len(fields) < 2:
            notes.append(f"shadow line {number}: no password field; skipped")
            continue
        if len(found) >= MAX_ACCOUNTS:
            break
        fields += [""] * (9 - len(fields))
        info = password_info(fields[1], "shadow")
        changed = _int(fields[2])
        info.update(last_change=_day(fields[2]), must_change=changed == 0, min_days=_int(fields[3]),
                    max_days=_int(fields[4]), warn_days=_int(fields[5]), inactive_days=_int(fields[6]),
                    expires=_day(fields[7]))
        found[fields[0]] = info
    return found


def parse_group(text: str, notes: list[str]) -> list[dict]:
    groups = []
    for number, line in _lines(text):
        fields = line.split(":")
        if len(fields) < 3:
            notes.append(f"group line {number}: {len(fields)} fields, not 4; skipped")
            continue
        if len(groups) >= MAX_ACCOUNTS:
            break
        members = [m.strip() for m in (fields[3] if len(fields) > 3 else "").split(",") if m.strip()]
        groups.append({"name": fields[0], "gid": _int(fields[2]), "members": members[:MAX_ACCOUNTS]})
    return groups


_INCLUDE = re.compile(r"[#@](include|includedir)\s+(\S.*)$")
_USER_SPEC = re.compile(r"((?:[^\s,]+\s*,\s*)*[^\s,]+)\s+(.+)$")
_ALIAS = re.compile(r"(User|Runas|Host|Cmnd|Cmd)_Alias\s+(.*)$")


def _sudo_lines(text: str):
    """Logical lines (backslash continuations joined) with comments removed, keeping #include and #uid."""
    joined, start = "", None
    for number, raw in enumerate(unixtext.lines(text), 1):
        if start is None:
            start = number
        if raw.endswith("\\"):
            joined += raw[:-1] + " "
            continue
        line, joined = (joined + raw).strip(), ""
        first = start
        start = None
        if not line:
            continue
        if _INCLUDE.match(line):
            yield first, line
            continue
        if line.startswith("#") and not re.match(r"#\d", line):
            continue
        cut = re.search(r"(?<!\\)\s#(?!\d)", line)
        yield first, (line[:cut.start()] if cut else line).strip()


def parse_sudoers(text: str, path: str, rules: list[dict], aliases: dict, includes: list[tuple[str, str]],
                  notes: list[str]) -> None:
    """Add a sudoers file's user specifications to `rules`, its User_Alias definitions to `aliases`, and its
    include directives to `includes` as (directive, target)."""
    for number, line in _sudo_lines(text):
        found = _INCLUDE.match(line)
        if found:
            includes.append((found.group(1), found.group(2).strip().strip('"')))
            continue
        if line.startswith("Defaults"):
            continue
        alias = _ALIAS.match(line)
        if alias:
            if alias.group(1) == "User":
                for part in alias.group(2).split(":"):
                    name, _, members = part.partition("=")
                    aliases[name.strip()] = [m.strip() for m in members.split(",") if m.strip()]
            continue
        # "root<TAB>ALL=...", "alice, %wheel ALL=...": spaces or tabs, and spaces around the user list's commas
        found = _USER_SPEC.match(line)
        if not found or "=" not in found.group(2):
            notes.append(f"{path} line {number}: not a user specification; skipped")
            continue
        who, rest = re.sub(r"\s+", "", found.group(1)), found.group(2)
        if len(rules) >= MAX_SUDO_RULES:
            notes.append(f"more than {MAX_SUDO_RULES} sudo rules; the rest not read")
            return
        rules.append({"file": path, "line": number, "who": [w.strip() for w in who.split(",") if w.strip()],
                      "rule": rest.strip(), "nopasswd": "NOPASSWD:" in rest})


def sudo_index(rules: list[dict], aliases: dict, notes: list[str]) -> dict[str, list[int]]:
    """who token -> the numbers of the rules naming it, User_Aliases expanded (a few levels deep): built once, so
    looking an account up costs its own tokens, not every rule. Every step (alias members walked, names indexed)
    counts against MAX_WORK; an alias that expands to more than MAX_ALIAS_MEMBERS names is cut there, with a note,
    and each rule that uses it is marked `membership_incomplete`."""
    expanded_alias: dict[str, tuple[set[str], bool]] = {}
    work = 0

    def expand(name: str) -> tuple[set[str], bool]:
        nonlocal work
        if name not in expanded_alias:
            found, frontier, cut = set(), [name], False
            for _ in range(4):   # aliases of aliases
                following = []
                for alias in frontier:
                    for member in aliases.get(alias, ()):
                        work += 1
                        if len(found) >= MAX_ALIAS_MEMBERS or work > MAX_WORK:
                            cut = True
                            break
                        if member not in found:
                            found.add(member)
                            if member in aliases:
                                following.append(member)
                    if cut:
                        break
                if cut:
                    break
                frontier = following
            if cut:
                notes.append(f"sudoers: User_Alias {name} expands to more than "
                              + (f"{MAX_ALIAS_MEMBERS} names" if len(found) >= MAX_ALIAS_MEMBERS else
                                 f"the work cap allows ({MAX_WORK} steps)")
                              + "; the rules using it are marked membership incomplete")
            expanded_alias[name] = (found, cut)
        return expanded_alias[name]

    index: dict[str, list[int]] = {}
    capped = False
    for number, rule in enumerate(rules):
        # the rule's list as sudo reads it: in order, each item (an exclusion when it starts with !) with the names
        # it stands for, aliases expanded; the last item that names an account decides (sudo_for). An exclusion was
        # dropped here, so "ALL, !alice" was listed as alice's (the engineering review's D-409)
        rule["_who_order"] = []
        for who in rule["who"]:
            negated, token = who.startswith("!"), who.lstrip("!")
            members, cut = expand(token) if token in aliases else (set(), False)
            # (excludes?, the names it stands for, through an alias?, its list cut at a cap?, as written)
            rule["_who_order"].append((negated, {token} | members, token in aliases, cut, who))
        where = f"{rule['file']} line {rule['line']}"
        literal = [who for who in dict.fromkeys(rule["who"]) if not who.startswith("!")]
        # The rule's own names (users, %groups, #uids, ALL, alias names) are always indexed, never capped: an alias
        # placed first cannot hide a grant to a name that follows it (their number is bounded by the file's size).
        for token in literal:
            index.setdefault(token, []).append(number)
        added = set(literal)
        for who in literal:
            if who not in aliases:
                continue
            if work > MAX_WORK:
                rule["membership_incomplete"] = True
                if not capped:
                    capped = True
                    notes.append(f"sudoers: more than {MAX_WORK} steps matching rules to names; from {where} on, "
                                 f"User_Alias members are not matched to accounts (the rules' own names still are)")
                break
            members, cut = expand(who)
            if cut:
                rule["membership_incomplete"] = True
            work += len(members)
            room = MAX_ALIAS_MEMBERS - (len(added) - len(literal))
            fresh = [m for m in sorted(members) if m not in added and not m.startswith("!")]
            if len(fresh) > room:
                rule["membership_incomplete"] = True
                notes.append(f"sudoers: {where}: its aliases expand to more than {MAX_ALIAS_MEMBERS} names "
                             f"(at User_Alias {who}); the rest are not matched to accounts")
                fresh = fresh[:max(room, 0)]
            for token in fresh:
                added.add(token)
                index.setdefault(token, []).append(number)
            work += len(fresh)
    return index


def sudo_for(user: dict, groups: list[str], rules: list[dict], index: dict[str, list[int]]) -> list[dict]:
    """The rules that name this account: by name, #uid, %group (or %#gid), ALL, or a User_Alias of these."""
    names = {user["name"], "ALL"}
    if user.get("uid") is not None:
        names.add(f"#{user['uid']}")
    names |= {f"%{g}" for g in groups}
    if user.get("gid") is not None:
        names.add(f"%#{user['gid']}")
    numbers = set()
    for name in names:
        numbers.update(index.get(name, ()))
    out = []
    for n in sorted(numbers):
        rule, deciding = rules[n], None
        for item in rule.get("_who_order", ()):
            if item[1] & names:
                deciding = item                  # sudo: the last item naming the account decides
        if deciding is not None and deciding[0]:
            # excluded: kept in the list and said, never removed (an exclusion reached through an alias, or an alias
            # cut at a cap, is not evaluated as sudo would, and a sudoers file is the examined system's own: the
            # commit security review of 46e456af)
            sure = not deciding[2] and not deciding[3] and not rule.get("membership_incomplete")
            rule = dict(rule, _excluded=deciding[4] + ("" if sure else ", through an alias or a cut list: not sure"))
        out.append(rule)
    return out


# -- from a volume --------------------------------------------------------------------------------------------------

def _row(index, path: str):
    rows = [row for row in index.lookup_all(path) if not row["deleted"]]
    return rows[0] if rows else None


def _read_text(volume, disk, row, notes: list[str]) -> str | None:
    if row is None or row["kind"] != "file":
        return None
    if (row["size"] or 0) > MAX_ETC_FILE:
        notes.append(f"{row['path']}: {row['size']} bytes, larger than {MAX_ETC_FILE}; not read")
        return None
    try:
        return unixtext.text(b"".join(files.stream(volume, disk, row)))
    except Exception as exc:
        notes.append(f"{row['path']}: not read: {str(exc)[:200]}")
        return None


def read_sudoers(volume, disk, index, notes: list[str]) -> tuple[list[dict], dict, list[str]]:
    rules, aliases, read = [], {}, []
    queue = [("/etc/sudoers", 0)]
    seen = set()
    while queue:
        path, depth = queue.pop(0)
        if path in seen:
            continue
        seen.add(path)
        if len(read) >= MAX_SUDOERS_FILES:
            notes.append(f"more than {MAX_SUDOERS_FILES} sudoers files; {path} and the rest not read")
            break
        text = _read_text(volume, disk, _row(index, path), notes)
        if text is None:
            if path != "/etc/sudoers":
                notes.append(f"sudoers include {path} not on this volume")
            continue
        read.append(path)
        includes = []
        parse_sudoers(text, path, rules, aliases, includes, notes)
        for directive, target in includes:
            if depth + 1 > MAX_INCLUDE_DEPTH:
                notes.append(f"{path}: includes nested more than {MAX_INCLUDE_DEPTH} deep; {target} not read")
                continue
            target = target.replace("%h", "")   # sudo's host-name escape: not known offline
            if not target.startswith("/"):
                target = __import__("posixpath").normpath(path.rsplit("/", 1)[0] + "/" + target)   # ./x, ../x (D-409)
            if directive == "include":
                queue.append((target, depth + 1))
            else:
                folder = _row(index, target)
                if folder is None or folder["kind"] != "dir":
                    continue
                # sudo skips names that end in ~ or hold a dot (editor backups, package leftovers)
                names = sorted(r["name"] for r in index.children(folder["path"], include_deleted=False)
                               if r["kind"] == "file" and not r["name"].endswith("~") and "." not in r["name"])
                queue.extend((f"{folder['path']}/{n}", depth + 1) for n in names[:MAX_SUDOERS_FILES])
    return rules, aliases, read


def _when(row, field: str = "mtime") -> str | None:

    ns = row[field] if row is not None else None
    if ns is None:
        return None
    try:
        return bounded.utc(int(ns) / 1e9).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def _shadow_fields(text: str) -> dict[str, list[str]]:
    """name -> shadow's fields, for comparing two copies only: never put in the output (the hash is among them)."""
    found = {}
    for _, line in _lines(text):
        fields = line.split(":")
        if len(fields) >= 2 and len(found) < MAX_ACCOUNTS:
            found[fields[0]] = (fields + [""] * 9)[:9]
    return found


PASSWD_FIELDS = (("password field", "password"), ("uid", "uid"), ("gid", "gid"), ("gecos", "gecos"),
                 ("home", "home"), ("shell", "shell"))
SHADOW_FIELDS = {1: "password", 2: "password last changed", 3: "min days", 4: "max days", 5: "warn days",
                 6: "inactive days", 7: "expiry"}


def moved_lines(before: dict, now: dict) -> dict:
    """{name: (line in the backup, line now)} of the accounts in both files whose line is out of the order the others
    keep: the fewest that explain the new order (those outside the longest run of names still in the backup's order),
    so an account added or removed above, which shifts every later line, moves none. shadow-utils rewrite a file in
    its order and append new accounts: a line moved was moved by hand (the MCP server's round r1110c, item 1: php
    moved from line 29 up to line 12 of /etc/passwd, among the system accounts, and no field said so)."""
    import bisect

    shared = [name for name in now if name in before]              # in the file's order now
    old_rank = {name: n for n, name in enumerate(n for n in before if n in now)}
    ranks = [old_rank[name] for name in shared]
    tails, links, at_tail = [], [None] * len(ranks), []            # the longest increasing run of the old ranks
    for i, rank in enumerate(ranks):
        k = bisect.bisect_left(tails, rank)
        if k == len(tails):
            tails.append(rank)
            at_tail.append(i)
        else:
            tails[k], at_tail[k] = rank, i
        links[i] = at_tail[k - 1] if k else None
    kept, i = set(), at_tail[-1] if at_tail else None
    while i is not None:
        kept.add(i)
        i = links[i]
    return {name: (before[name].get("line"), now[name].get("line")) for i, name in enumerate(shared) if i not in kept}


def compare_backups(volume, disk, index, users: list[dict], passwd: str, shadow_text, groups: list[dict],
                    notes) -> dict | None:
    """The accounts against /etc/passwd-, shadow- and group-: the copies shadow-utils (useradd, usermod, userdel,
    passwd, groupadd, vipw ...) write of each file as it was before their change, so what the last change did. Each
    user gets `since_backup` (None: as in the backup; "added"; or the fields changed, a password only as "password",
    never its hash); the result lists the accounts the backup has and the file does not, and group memberships
    changed. None when there is no passwd-."""
    backup_row = _row(index, "/etc/passwd-")
    if backup_row is None:
        return None
    own: list[str] = []
    text = _read_text(volume, disk, backup_row, own)
    if text is None:
        notes.extend(own or ["/etc/passwd-: not read"])
        return None
    def first_of(parsed, where):
        """{name: its first line}: the one the system resolves a name by. A name on more than one line is said:
        a second line of a name, with another uid, is a way to give an account two identities (the adversarial
        review of 2026-11-12: the last line's fields were compared, and a duplicate above made a false move)."""
        found, repeats = {}, {}
        for u in parsed:
            if u["name"] in found:
                repeats.setdefault(u["name"], [found[u["name"]].get("line")]).append(u.get("line"))
            else:
                found[u["name"]] = u
        for name, lines in list(repeats.items())[:20]:
            notes.append(f"{where}: {name} is on {len(lines)} lines ({', '.join(map(str, lines[:8]))}): the system "
                         f"uses the first; the others are compared with nothing")
        return found

    before = first_of(parse_passwd(text, own), backup_row["path"])
    as_read = first_of(parse_passwd(passwd, []), "/etc/passwd")    # passwd's own fields (users' password is shadow's)
    shadow_row = _row(index, "/etc/shadow-")
    old_shadow_text = _read_text(volume, disk, shadow_row, own)
    old_shadow = _shadow_fields(old_shadow_text) if old_shadow_text is not None else None
    new_shadow = _shadow_fields(shadow_text) if shadow_text is not None else None
    moved = moved_lines(before, as_read)
    for user in users:
        was = before.get(user["name"])
        if was is None:
            user["since_backup"] = "added"
            continue
        now = as_read.get(user["name"], user)
        if user.get("line") is not None and now.get("line") is not None and user["line"] != now["line"]:
            # a later line of a name already given: the system never reads it, and it is compared with nothing
            user["since_backup"] = [f"duplicate name: line {user['line']}; the system uses line {now['line']}"]
            continue
        changed = [label for label, key in PASSWD_FIELDS if now.get(key) != was.get(key)]
        # what each changed passwd field was in the backup (the MCP server's round r1221: "shell" changed for mail, and
        # the old shell never established). passwd's fields only, never its password field nor shadow's: a password
        # is said only as changed, never shown
        was_values = {key: was.get(key) for label, key in PASSWD_FIELDS
                      if key != "password" and now.get(key) != was.get(key)}
        if was_values:
            user["backup_values"] = was_values
        if user["name"] in moved:
            then_line, now_line = moved[user["name"]]
            changed.append(f"line moved (line {then_line} in the backup, line {now_line} now)")
            user["line_moved"] = {"backup_line": then_line, "line": now_line}
        if old_shadow is not None and new_shadow is not None:
            now, then = new_shadow.get(user["name"]), old_shadow.get(user["name"])
            if (now is None) != (then is None):
                changed.append("shadow line " + ("added" if then is None else "removed"))
            elif now is not None:
                changed += [label for i, label in SHADOW_FIELDS.items() if now[i] != then[i]]
        user["since_backup"] = changed or None
    current = {u["name"] for u in users}
    removed = [{k: u.get(k) for k in ("name", "uid", "gid", "gecos", "home", "shell")}
               for name, u in before.items() if name not in current]
    group_row = _row(index, "/etc/group-")
    group_text = _read_text(volume, disk, group_row, own)
    group_changes = []
    if group_text is not None:
        old_groups = {g["name"]: g for g in parse_group(group_text, own)}
        new_groups = {g["name"]: g for g in groups}
        for name in sorted(set(old_groups) | set(new_groups)):
            then, now = old_groups.get(name), new_groups.get(name)
            if then is None or now is None:
                group_changes.append({"group": name, "change": "added" if then is None else "removed",
                                      "gid": (now or then)["gid"], "members": (now or then)["members"]})
                continue
            # set lookups (the commit security review of f040280: two lists of a hundred thousand members compared
            # item by item was 10^10 steps). No cap on the groups compared: one would let a padded file stop the
            # comparison before a sudo change (the review of 44c5890); the files' own 4 MiB limit bounds the work
            was, kept = set(then["members"]), set(now["members"])
            joined = [m for m in now["members"] if m not in was]
            left = [m for m in then["members"] if m not in kept]
            if joined or left or now["gid"] != then["gid"]:
                group_changes.append({"group": name, "change": "changed", "gid": now["gid"], "joined": joined,
                                      "left": left, **({"gid_was": then["gid"]} if now["gid"] != then["gid"] else {})})
    notes.extend(f"backup: {n}" for n in own)
    return {"passwd": backup_row["path"], "passwd_backup_written": _when(backup_row),
            "passwd_written": _when(_row(index, "/etc/passwd")),
            "shadow": shadow_row["path"] if shadow_row is not None and old_shadow is not None else None,
            "group": group_row["path"] if group_row is not None and group_text is not None else None,
            "added": sum(1 for u in users if u.get("since_backup") == "added"),
            "changed": sum(1 for u in users if isinstance(u.get("since_backup"), list)),
            "moved": len(moved),
            "removed": removed, "group_changes": group_changes}


MAX_PACKAGES_BY_NAME = 5       # installed packages named like an account, listed for it


@unixtext.told
def find_accounts(volume, disk, index) -> list[dict]:
    """The accounts of a Linux root on the volume (/etc/passwd), with shadow, group and sudoers; [] if none."""
    passwd_row = _row(index, "/etc/passwd")
    shadow_row = _row(index, "/etc/shadow")
    if passwd_row is None and shadow_row is None:
        return []
    notes: list[str] = []
    passwd = _read_text(volume, disk, passwd_row, notes)
    shadow_text = _read_text(volume, disk, shadow_row, notes)
    group_text = _read_text(volume, disk, _row(index, "/etc/group"), notes)
    users = parse_passwd(passwd, notes) if passwd is not None else []
    shadow = parse_shadow(shadow_text, notes) if shadow_text is not None else {}
    groups = parse_group(group_text, notes) if group_text is not None else []
    rules, aliases, sudoers = read_sudoers(volume, disk, index, notes)
    by_gid = {g["gid"]: g["name"] for g in groups if g["gid"] is not None}
    groups_of: dict[str, list[str]] = {}   # member -> its groups, built once (not users x groups x members)
    members = 0
    for group in groups:
        for member in dict.fromkeys(group["members"]):
            members += 1
            if members > MAX_WORK:
                break
            groups_of.setdefault(member, []).append(group["name"])
        if members > MAX_WORK:
            notes.append(f"/etc/group: more than {MAX_WORK} memberships; the rest not matched to accounts")
            break
    by_token = sudo_index(rules, aliases, notes)
    links, matched = 0, set()
    # whether an account's software is installed: the packages dpkg's status lists as installed whose name begins
    # with the account's (mysql: mysql-server; postgres: postgresql), and whether its home folder is on the volume
    # (the MCP server's round r1221: "no analysis says whether a service in /etc/passwd, webmin, is actually
    # installed"). A match by name, an inference: a service's package can be named otherwise, or not come from dpkg
    installed = None
    status_row = _row(index, "/var/lib/dpkg/status")
    status_text = _read_text(volume, disk, status_row, notes) if status_row is not None else None
    if status_text is not None:
        from . import packages

        # sorted once by their lower-case names, each account's range found by bisection: every account against
        # every package was accounts x packages, both from the evidence (the commit security review of 2fbeeea5)
        installed = sorted({(pkg.lower(), pkg) for pkg, _, _, status, _, _ in packages.dpkg_database(
                                status_text, packages.dpkg_updates(volume, disk, index, notes))
                            if pkg and packages.is_installed(status)})
    for user in users:
        named = user["name"].lower()
        if installed is None or not named:
            user["packages_by_name"] = None
        else:
            # the names starting with the user's lie together in the sorted list: the first few from where it would
            # go, kept while they still start with it (a slice, not a counted loop: bounded's rule, test_bounded)
            at = bisect.bisect_left(installed, (named, ""))
            user["packages_by_name"] = [pkg for low, pkg in installed[at:at + MAX_PACKAGES_BY_NAME]
                                        if low.startswith(named)]
        home = _row(index, user["home"]) if user.get("home") else None
        user["home_exists"] = None if not user.get("home") else (home is not None and home["kind"] == "dir")
        if user["name"] in shadow:
            user["password"] = shadow[user["name"]]
        elif user["password"] is None and shadow_text is not None:
            user["notes"] = ["passwd says the password is in shadow, which has no line for this account"]
        primary = by_gid.get(user["gid"])
        member_of = list(dict.fromkeys(([primary] if primary else []) + groups_of.get(user["name"], [])))
        user["primary_group"] = primary
        user["groups"] = member_of
        user["login_shell"] = bool(user["shell"]) and not user["shell"].endswith(NO_LOGIN_SHELLS)
        user.setdefault("notes", [])
        applying = sudo_for(user, member_of, rules, by_token) if links <= MAX_WORK else []
        links += len(applying)
        if links > MAX_WORK:   # a rule for ALL over very many accounts: the output itself would be that large
            applying = []
            matched = None
            user["notes"].append(f"sudo rules not matched: more than {MAX_WORK} account and rule pairs in all")
        if matched is not None:
            matched.update((r["file"], r["line"]) for r in applying)
        user["sudo"] = [{"file": r["file"], "line": r["line"], "rule": r["rule"], "nopasswd": r["nopasswd"],
                         "membership_incomplete": r.get("membership_incomplete", False),
                         "excluded": r.get("_excluded")} for r in applying]
    backup = compare_backups(volume, disk, index, users, passwd, shadow_text, groups, notes) if passwd is not None \
        else None
    if backup is not None:
        notes.append("since_backup: each account against /etc/passwd- (and shadow-, group-), the copies useradd, "
                     "usermod, userdel, passwd, vipw and the like write before their change: what the last such "
                     "change did. A hand edit of /etc/passwd leaves the backup as it was, so the difference then "
                     "spans more than one change, and an editor that wrote no backup leaves no trace in it. "
                     "\"line moved\" (line_moved): the account's line is out of the order the other accounts keep "
                     "between the two files; the tools rewrite a file in its order and append new accounts, so a "
                     "moved line was moved by hand, as to put an account among the system ones")
    known = {u["name"] for u in users}
    for name in shadow:
        if name not in known:
            notes.append(f"shadow names {name}, which passwd does not")
    if passwd_row is not None and passwd is None:
        notes.append("/etc/passwd not read")
    # the rules under no account above (the MCP server's round r1232: they were in the count alone, and the file had to be
    # read to see them). Not known where the accounts or the groups were not all read: a rule could be one of theirs
    whole = matched is not None and passwd is not None and group_text is not None and members <= MAX_WORK \
        and max(len(users), len(groups)) < MAX_ACCOUNTS
    unmatched = [{"file": r["file"], "line": r["line"], "who": r["who"], "rule": r["rule"], "nopasswd": r["nopasswd"],
                  "membership_incomplete": r.get("membership_incomplete", False)}
                 for r in rules if (r["file"], r["line"]) not in matched] if whole else None
    if unmatched:
        notes.append("sudo_unmatched: rules that name none of the accounts listed: a group with no members, an account that was "
                     "removed, or one kept elsewhere, as in a directory service (LDAP), which such a rule would still serve")
    finding = {"system": "linux", "artifact": passwd_row["path"] if passwd_row else None, "location": None,
             "shadow": shadow_row["path"] if shadow_row else None, "sudoers": sudoers, "users": users,
             "groups": groups, "sudo_rules": len(rules), "sudo_unmatched": unmatched, "backup": backup,
             # each sudoers file's own times beside its rules (the MCP server's round r1220: whether /etc/sudoers was
             # changed was checked apart, by find): a rule added leaves the file's modified time at that write
             "sudoers_times": [{"path": path, "modified": _when(_row(index, path)),
                                "changed": _when(_row(index, path), "ctime")} for path in sudoers],
             "notes": notes}
    try:
        accountlog.link(finding, volume, disk, index)
    except Exception as exc:        # noqa: BLE001 - the logs are beside the accounts: never lose those for them
        finding["notes"].append(f"the account changes in auth.log and secure could not be linked ({type(exc).__name__}: "
                                f"{str(exc)[:200]}): log_lines are missing or partial; read the logs with text-logs")
    return [finding]


# -- ext inode owner and mode ---------------------------------------------------------------------------------------


FILE_TYPES = {statmod.S_IFREG: "file", statmod.S_IFDIR: "directory", statmod.S_IFLNK: "symlink",
              statmod.S_IFCHR: "character device", statmod.S_IFBLK: "block device", statmod.S_IFIFO: "fifo",
              statmod.S_IFSOCK: "socket"}


def ext_inode_owner(raw) -> dict:
    """Owner, group, mode, links and dtime from dissect.extfs's raw inode struct (`INode.inode`)."""
    mode = raw.i_mode
    uid = raw.i_uid | (getattr(raw, "i_uid_high", 0) or 0) << 16
    gid = raw.i_gid | (getattr(raw, "i_gid_high", 0) or 0) << 16
    return {"uid": uid, "gid": gid, "mode": f"{mode & 0o7777:04o}", "permissions": mode_text(mode),
            "file_type": FILE_TYPES.get(statmod.S_IFMT(mode), f"unknown ({statmod.S_IFMT(mode):#o})"),
            "links": raw.i_links_count, "dtime": raw.i_dtime or None}


def owner_of_node(node) -> dict | None:
    """ext_inode_owner of dissect.extfs's INode; None where its inode is lost, whose zeros would say root."""
    return None if node.cdexp_lost() else ext_inode_owner(node.inode)


def names(volume, disk, index) -> tuple[dict, dict]:
    """uid -> user name and gid -> group name from the volume's /etc/passwd and /etc/group ({} where absent)."""
    notes: list[str] = []
    users, groups = {}, {}
    text = _read_text(volume, disk, _row(index, "/etc/passwd"), notes)
    for user in parse_passwd(text, notes) if text else []:
        if user["uid"] is not None:
            users.setdefault(user["uid"], user["name"])
    text = _read_text(volume, disk, _row(index, "/etc/group"), notes)
    for group in parse_group(text, notes) if text else []:
        if group["gid"] is not None:
            groups.setdefault(group["gid"], group["name"])
    return users, groups


def ext_owner(volume, disk, index, row) -> dict | None:
    """The `owner` of an ext entry, read from its inode on demand: uid and gid with their names from the volume's
    /etc/passwd and /etc/group, mode, permissions, links, dtime. None when the inode cannot be read."""
    if volume.fs_type != "ext" or row["ref"] is None:
        return None
    try:
        info = owner_of_node(volume.fs.get_inode(row["ref"]))
    except Exception:
        return None
    if info is None:
        return None
    try:
        users, groups = names(volume, disk, index)
    except Exception:
        users, groups = {}, {}
    info["user"] = users.get(info["uid"])
    info["group"] = groups.get(info["gid"])
    return info
