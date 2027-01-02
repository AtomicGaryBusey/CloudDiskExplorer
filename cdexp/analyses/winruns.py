"""Windows run-history analyses, moved from ops.py with no change of behaviour (the owner's lifecycle choice of 2026-12-19: ops.py split into a module per analysis, a group at a time): launched, ps-history and clock-changes, which join other analyses' rows. Those they call are looked up through ops, where tests replace them. ops re-exports their names."""

from __future__ import annotations

from .. import ops as _ops
from ..unread import failed_because

from .. import cli
from .. import norows
from ..norows import Looked
from collections import Counter
import itertools
import math
import ntpath
import bisect
import functools
import re
from ..ops import (BEFORE_FIRST_BOOT, BOOT_EVENTS_NS, BOOT_START_WITHIN, CHANGE_RECORD_WITHIN, CLOCK_COLUMNS, CLOCK_JUMP, CLOCK_SAME_NS, COMMAND_FILE, DEVICE_PREFIX, EVTX_DEFAULT, KNOWN_FOLDERS, LAUNCHED_COLUMNS, LAUNCHED_SHARES, MAX_CLOCK_SESSIONS, MAX_EVENTS_SHOWN, MAX_LAUNCHED_PATHS, MAX_RAN_NOT_INSTALLED, MAX_UNINSTALL_COMMAND, PROGRAM_FOLDER, PS_HISTORY_COLUMNS, Result, SERVICE_START_RECORDS, SESSION_OFFSET_AGREE_NS, SET_AT_BOOT_NS, SLOW_START_OFF_NS, SLOW_START_WITHIN_NS, STANDARD_PROGRAM_FOLDER, STARTS, STOPS, STEP_BESIDE_NS, UNLOGGED_STEP_NS, WINDOW_EVENTS, WRITTEN_LATE, _csv_line, _jsonl, _ns_text, _simple_result)

SECOND_RECORD = "logon, second record"     # of a logon with two sessions (evtx.second_of_logon)


def _windows_path(path: str | None) -> tuple[str | None, str] | None:
    """(drive letter or None, the path from its volume's root, lower case) of a program's path or an InstallLocation,
    whatever form it came in: a drive letter, \\??\\, a known folder's GUID put back, or a device (\\Device\\
    HarddiskVolumeN, \\Volume{GUID}) as BAM writes it, whose drive is not known (None). None for another form. `..` is
    followed as Windows does: a folder written with it could pass for one of the account's own."""
    def from_root(rest):
        return ntpath.normpath("\\" + rest.lstrip("\\"))

    if not path:
        return None
    text = path.strip().strip('"').replace("/", "\\").lower()
    for prefix in ("\\??\\", "\\\\?\\"):
        if text.startswith(prefix):
            text = text[len(prefix):]
    head, _, rest = text.partition("\\")
    if head in KNOWN_FOLDERS:
        text = KNOWN_FOLDERS[head] + "\\" + rest
    if re.match(r"^[a-z]:(?:\\|$)", text):
        return text[0], from_root(text[2:])
    device = DEVICE_PREFIX.match(text)
    if device:
        return None, from_root(text[device.end():])
    return None


# two levels below AppData and still no single program's: links that start programs, the links of packaged apps, what the programs
# of one account share, and what Windows puts there for programs that write to Program Files
SHARED_BELOW_APPDATA = re.compile(r"microsoft\\(?:windows|windowsapps|internet explorer)(?:\\|\Z)|programs\\common\Z|npm\\node_modules\Z|"
                                  r"virtualstore\\(?:program files(?: \(x86\))?|programdata|windows)\Z")


def _own_folder(path: str, profile: str | None = None, one_account: bool = False) -> bool:
    """Whether a folder (from its volume's root, lower case) is one that a single program can own: PROGRAM_FOLDER. For a program
    installed for one account (`one_account`) only one in that account's own `profile`, as the account itself writes the entry and
    could claim any folder with it; there also a folder in its AppData, where many such installers put it (Discord, Slack)."""
    if not one_account:
        return bool(PROGRAM_FOLDER.fullmatch(path))
    if not profile or not path.startswith(profile + "\\"):
        return False
    bases = ("\\appdata\\local\\", "\\appdata\\roaming\\", "\\local settings\\application data\\", "\\application data\\")
    if any(path.startswith(profile + base) and SHARED_BELOW_APPDATA.match(path, len(profile + base)) for base in bases):
        return False
    if PROGRAM_FOLDER.fullmatch(path):
        return True
    for base in bases:
        if path.startswith(profile + base):
            first, _, deeper = path[len(profile + base):].partition("\\")
            # a folder that many programs share is none's; of a maker's folder, one below it can be
            return bool(first) and first not in ("temp", "packages") and bool(
                deeper or first not in ("microsoft", "google", "programs", "apps", "npm", "virtualstore"))
    return False


@functools.lru_cache(maxsize=16_384)
def _command_folders(command: str | None, icon: str | None, profile: str | None = None, one_account: bool = False) -> tuple:
    """The folders of the files an Uninstall entry's UninstallString and DisplayIcon name, as (drive, path), each one a
    program can own (PROGRAM_FOLDER): an entry with no InstallLocation, as most are on Windows XP, still says where
    its program is by where its uninstaller is. PROGRA~1 and PROGRA~2 are read as Program Files and Program Files
    (x86), their short names as a rule; no other short name is."""
    folders = []
    for text in (command, icon):
        for found in COMMAND_FILE.finditer((text or "")[:MAX_UNINSTALL_COMMAND]):
            place = _windows_path(found.group())
            if place is None:           # not a drive's path after all: evidence never ends the run
                continue
            drive, path = place
            path = re.sub(r"^\\progra~([12])(?=\\)", lambda m: "\\program files" + (" (x86)" if m[1] == "2" else ""), path)
            folder = path.rpartition("\\")[0]
            # one account's: a web app that Edge made for it names Edge's own setup.exe as its uninstaller
            if _own_folder(folder, profile, one_account) and (drive, folder) not in folders:
                folders.append((drive, folder))
    return tuple(folders)


def _entry_name(program: dict) -> str:
    return (program["name"] + (f" (for {program['user']} alone)" if program.get("user") else "")
            + (" (Windows leaves it out of its own list of apps)" if program.get("system_component") else ""))


PACKAGE_FOLDER = re.compile(r"\\program files\\windowsapps\\([^\\]+)\\.")
MAKERS = {"microsoft"}          # a first word that says who made a program, and not which one it is


def _packages_of(paths: list, registered: dict) -> str | None:
    """The packages (Microsoft Store, MSIX) whose folders a program's paths are in: the folder is named for the package, and Windows
    keeps others from writing there. `registered`: {a package's full name, lower case: the accounts it is registered for now}. A path
    that names a device and no drive can be another volume's, where anyone can make such a folder: said."""
    found: dict = {}
    for drive, path in filter(None, map(_windows_path, paths)):
        got = PACKAGE_FOLDER.match(path)
        if got and drive in ("c", None):
            found[got[1]] = found.get(got[1], False) or drive == "c"
    shown = []
    for full, on_c in found.items():
        users = registered.get(full)
        shown.append(full + (f" (registered for {', '.join(sorted(users))}" if users else
                             " (not registered for an account now: an earlier version, or removed")
                     + (")" if on_c else "; its path names a device, not a drive, so which volume was not checked)"))
    return " | ".join(shown[:3]) + (f" and {len(shown) - 3} more" if len(shown) > 3 else "") if shown else None


def _uninstall_of(paths: list, name: str, programs: list) -> tuple[str | None, str | None]:
    """(the Uninstall entries that name a program run, how): every entry whose InstallLocation (a program's folder,
    PROGRAM_FOLDER), or with none the folder its uninstaller is in (_command_folders), holds one of its paths, the
    most specific first, the drives compared where both are known; else
    every entry whose name's first word is the file name's (an inference), but not one whose InstallLocation holds
    none of its paths. (None, None) where none does."""
    runs = [p for p in (_windows_path(x) for x in paths) if p]
    held, unchecked = [], False
    for program in programs:
        whose = program.get("profile"), bool(program.get("user"))
        if program.get("install_location"):
            place = _windows_path(program["install_location"])
            # no drive letter, or not a folder one program can own: claims nothing
            places = () if place is None or place[0] is None or not _own_folder(place[1], *whose) else (place,)
            shown = f"InstallLocation {program['install_location']}"
        else:
            places, shown = _command_folders(program.get("uninstall_command"), program.get("display_icon"), *whose), None
        hits = [(place, drive) for place in places for drive, path in runs
                if path.startswith(place[1] + "\\") and (drive is None or drive == place[0])]
        if hits:
            place, drive = max(hits, key=lambda hit: (len(hit[0][1]), hit[1] is not None))
            held.append((len(place[1]), program, bool(STANDARD_PROGRAM_FOLDER.fullmatch(place[1])),
                         shown or f"{place[0].upper()}:{place[1]}, where its UninstallString or DisplayIcon has a file "
                                  f"(it gives no InstallLocation): an inference", shown is None))
            unchecked |= drive is None
    if held:
        held.sort(key=lambda item: -item[0])
        standard = all(item[2] for item in held)
        names = [_entry_name(item[1]) for item in held]
        shown = " | ".join(names[:3]) + (f" and {len(names) - 3} more" if len(names) > 3 else "")
        how = (f"its folder: {held[0][3]}" if len(held) == 1 else
               f"its folder, held by {len(held)} entries' InstallLocations, the most specific first "
               f"({held[0][1]['install_location']})" if not any(item[4] for item in held) else
               f"its folder, held by {len(held)} entries, the most specific first ({held[0][3]})")
        if not standard:
            how += ("; a folder outside the standard program folders (Program Files, AppData\\Local\\Programs): "
                    "an inference, as anyone can name any folder there")
        if unchecked:
            how += "; its path names a device, not a drive, so which volume was not checked"
        return shown, how
    # by name: the entry's first word is the file name's first word, a bitness or version number at its end aside
    # (CCleaner64, Eraser 6.2), never a word that only begins it (googledrivesync is not Google Chrome's); an entry
    # that gives an InstallLocation is taken only where that folder holds one of its paths
    first = re.match(r"[a-z]+", name.lower())
    stem = first.group(0) if first else ""
    if stem in MAKERS:          # microsoft.photos.exe is not Microsoft Visual C++'s
        return None, None
    matched = []
    for program in programs:
        word = re.match(r"[a-z]+", (program.get("name") or "").lower())
        if not word or len(word.group(0)) < 4 or word.group(0) != stem:
            continue
        whose = program.get("profile"), bool(program.get("user"))
        if whose[1] and not (whose[0] and any(path.startswith(whose[0] + "\\") for _, path in runs)):
            continue            # one account's entry names only what ran from that account's profile
        if program.get("install_location"):
            place = _windows_path(program["install_location"])
            if place is None or place[0] is None or not _own_folder(place[1], *whose) or runs and not any(
                    path.startswith(place[1] + "\\") and (drive is None or drive == place[0]) for drive, path in runs):
                continue
        matched.append(program)
    if not matched:
        return None, None
    shown = " | ".join(_entry_name(p) for p in matched[:3]) + (f" and {len(matched) - 3} more" if len(matched) > 3 else "")
    return shown, ("its name (the entry's first word is the file name's: an inference)" if len(matched) == 1 else
                   f"its name, by {len(matched)} entries alike (each one's first word is the file name's: an inference)")


def _program_key(path: str | None, cut: bool = False) -> tuple[str, str] | None:
    """(key, name) of an executable's path, any separator: the file name upper-cased and cut at 29 characters, as a
    prefetch file's name is; None where it is not an .exe. `cut`: a prefetch file's name, which at 29 characters has
    lost its end, .EXE included."""
    name = (path or "").replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    if not name.lower().endswith(".exe") and not (cut and len(name) == 29):
        return None
    return name.upper()[:29], name


def _per_path_text(per_path: dict) -> str | None:
    """Where a program's name was seen in two or more folders: each path, by what, with its runs where counted."""
    if len(per_path) < 2:
        return None
    parts = []
    for held in per_path.values():
        seen = ", ".join(f"{source} {runs} run(s)" if runs is not None else source
                         for source, runs in sorted(held["sources"].items()))
        parts.append(f"{held['path']}: {seen}")
    return " | ".join(parts)


PREFETCH_WRITTEN_WITHIN = 60       # seconds after a run its prefetch file can be new without a word


def _seconds_after(later: str, earlier: str) -> float | None:
    """How many seconds `later` is after `earlier`, two times as the rows write them; None where one is no date (the
    evidence's "(out of range: ...)")."""
    import datetime as _dt

    try:
        a, b = (_dt.datetime.fromisoformat(t[:26].rstrip("Z")) for t in (later, earlier))
        return (a - b).total_seconds()
    except (ValueError, TypeError):
        return None


def _prefetch_made_after(last: str, first: str, modified: str | None, changes) -> str:
    """Why a program's first prefetch file was created (`first`) after its last recorded run: what is known of it, for
    its row's note. On four images (Windows XP, two of 7, and 10) 204 prefetch files were created after the last run
    they hold: 202 of them by at most 28 s, one by 2,650.6 s with the clock set 2,640.4 s forward in between, and one
    whose contents were last written before it was created. `changes`: called only for a gap the delay does not
    explain, it gives (the clock changes logged, as clock-changes' rows; why they were not read, or None)."""
    gap = _seconds_after(first, last)
    if gap <= PREFETCH_WRITTEN_WITHIN:
        return (f"prefetch_first is {gap:.1f} s after last_run: Windows writes a program's prefetch file up to some "
                f"seconds after it starts (about 10 s, as a rule), so the file's creation follows the run it records")
    said = f"prefetch_first is {gap:.1f} s after last_run, more than Windows takes to write the file"
    if (written := _seconds_after(first, modified)) is not None and written > 0:
        return said + (f": the file was last modified at {modified}, before it was created, so it was not first written "
                       f"where it is now and its creation is no time of a run")
    logged, unread = changes()
    between = {}                    # the System and the Security log can each have one change: once by its times
    for row in logged:
        old, new, jump = row.get("old_time"), row.get("new_time"), row.get("jump_seconds")
        inside = [_seconds_after(old, last), _seconds_after(first, new)] if row.get("logged") and jump else [None]
        if all(x is not None and x >= 0 for x in inside):
            between.setdefault((old, new), row)
    set_by = sum(row["jump_seconds"] for row in between.values())
    if between and 0 <= gap - set_by <= PREFETCH_WRITTEN_WITHIN:
        named = "; ".join(f"{row['source']}, record {row['record']}" for row in list(between.values())[:3])
        return said + (f": the clock was set {set_by:+.1f} s between the two ({named}), which leaves {gap - set_by:.1f} s, "
                       f"the time Windows takes to write it")
    return said + (f"; whether the clock was set in between could not be told ({unread}), so why is not known" if unread else
                   f"; the {len(between)} clock change(s) logged between them, {set_by:+.1f} s in all, do not account for "
                   f"it: why is not known" if between else
                   "; no clock change is logged between them: why is not known")


def run_launched(session, opts, log) -> Result:
    """Every program Windows recorded as run, one row each, across Prefetch (run counts and last run), UserAssist (a
    user's launches from Explorer), BAM (last run, per user), the Shimcache and Amcache (files Windows saw, which is
    not a run), and jump lists (programs that opened files). The MCP server's round r1203, ask 6: an "ever launched"
    summary, put together by hand from five analyses before. Executables are joined by file name, cut at 29
    characters as Prefetch cuts them, so two programs of one name in different folders are one row (paths lists
    them); jump lists name a program by its AppID, not its file, and are rows of their own."""
    import types as _types

    from ..gui.analysis import KINDS

    programs: dict = {}
    notes: list = []
    left_out = Counter()
    silent: list = []           # why each source gave nothing, as no_rows takes the reasons
    joined_from: list = []      # the Windows installations whose hives gave rows, where there is more than one

    def heard(name, result):
        """What a source, its rows read, says of having none, or of what it did not read."""
        said = norows.of_result(name, result)
        if not said and (problems := (getattr(result, "summary", None) or {}).get("problems")):
            said = [("not read", f"{name}: {problems} problem(s) in reading it, which `{name}` gives")]
        silent.extend(said)

    def entry(key, name):
        got = programs.get(key)
        if got is None:
            got = programs[key] = {"program": name, "sources": set(), "paths": [], "prefetch_runs": None,
                                   "prefetch_files": 0, "prefetch_first": None, "first_modified": None, "prefetch_last": None,
                                   "userassist_runs": None, "userassist_last": None, "bam_last": None,
                                   "users": set(), "shimcache": 0, "amcache": 0, "jumplist": False,
                                   "per_path": {}}
        if len(name) > len(got["program"]):
            got["program"] = name            # the whole name, where Prefetch gave it cut
        return got

    def later(a, b):
        return b if a is None or (b is not None and b > a) else a

    def add_path(got, path):
        if path and path not in got["paths"] and len(got["paths"]) < MAX_LAUNCHED_PATHS:
            got["paths"].append(path)

    def per(got, path, source, runs=None):
        """What each path of a program's name was seen by, and its runs: one row joins same-named programs from
        different folders, and their counts were added together (the MCP server's round r1218: whois.exe from
        D:\\Drivers\\Whois and C:\\Program Files\\Whois)."""
        if not path:
            return
        key = path.casefold()
        if key not in got["per_path"] and len(got["per_path"]) >= MAX_LAUNCHED_PATHS:
            return
        held = got["per_path"].setdefault(key, {"path": path, "sources": {}})
        if runs is None:
            held["sources"].setdefault(source, None)
        else:
            held["sources"][source] = (held["sources"].get(source) or 0) + runs

    # each step as "read K of 100", which a GUI job and the MCP server take its progress from: launched ran 315 s with
    # none (the MCP server's round r1218). In hundredths by each source's share of the time, not quarters: the
    # registry's step is over half the run (measured on the Windows 10 image: 58, 15, 13 and 14 per cent), and an
    # estimate taken from equal quarters grew from 431 s to 1,323 s (the MCP server's round r1221)
    log(f"read 0 of 100 (source 1 of 4); reading execution evidence in the registry (UserAssist, Shimcache, Amcache, "
        f"BAM)")
    try:
        execution = _ops.run_execution(session, _types.SimpleNamespace(**KINDS["execution"][1]), lambda m: None)
        for row in execution.rows:
            known = _program_key(row["path"])
            if known is None:
                left_out[row["source"]] += 1
                continue
            got = entry(*known)
            got["sources"].add(row["source"])
            add_path(got, row["path"])
            per(got, row["path"], row["source"], row.get("run_count") if row["source"] == "userassist" else None)
            if row["source"] == "userassist":
                got["userassist_runs"] = (got["userassist_runs"] or 0) + (row["run_count"] or 0)
                got["userassist_last"] = later(got["userassist_last"], row["time"])
                if row["user"]:
                    got["users"].add(row["user"])
            elif row["source"] == "bam":
                got["bam_last"] = later(got["bam_last"], row["time"])
                if row["user"]:
                    got["users"].add(row["user"])
            elif row["source"] in ("shimcache", "amcache"):
                got[row["source"]] += 1
        notes.extend(f"execution: {n}" for n in execution.notes
                     if ("not found" in n or "not read" in n) and not n.startswith("0 rows: "))
        heard("execution", execution)
        joined_from[:] = (getattr(execution, "summary", None) or {}).get("installations") or []
    except SystemExit as exc:
        notes.append(f"the registry's execution evidence not read: {exc}")
        silent.append(("not read", notes[-1]))
    log(f"read {LAUNCHED_SHARES[0]} of 100 (source 2 of 4); reading Prefetch's run counts")
    try:
        prefetch_opts = _types.SimpleNamespace(**{**KINDS["prefetch"][1], "list_only": True, "run_counts": True})
        listed = _ops.run_prefetch(session, prefetch_opts, lambda m: None)
        for row in listed.rows:
            known = _program_key(row["executable"], cut=True)
            if known is None:
                left_out["prefetch"] += 1
                continue
            got = entry(*known)
            got["sources"].add("prefetch")
            got["prefetch_files"] += 1
            per(got, row.get("executable_path"), "prefetch", row["run_count"] if row["run_count"] is not None else None)
            if row["run_count"] is not None:
                got["prefetch_runs"] = (got["prefetch_runs"] or 0) + row["run_count"]
            got["prefetch_last"] = later(got["prefetch_last"], row["last_run"])
            if row["file_created"] and (got["prefetch_first"] is None or row["file_created"] < got["prefetch_first"]):
                got["prefetch_first"], got["first_modified"] = row["file_created"], row.get("file_modified")
        heard("prefetch", listed)
        notes.extend("prefetch: " + n.removeprefix("0 rows: ") for n in getattr(listed, "notes", None) or () if norows.NOT_USUAL in n)
    except SystemExit as exc:
        notes.append(f"Prefetch not read: {exc}")
        silent.append(("not read", notes[-1]))
    unread, accounts_left_out, not_whole, by_account = [], False, False, set()
    registered: dict = {}
    log(f"read {sum(LAUNCHED_SHARES[:2])} of 100 (source 3 of 4); reading the installed programs (Uninstall keys)")
    try:
        from .. import winsys

        systems = winsys.find_system(session.volume, session.disk, session.index)
        uninstall = [p for finding in systems for p in finding.get("programs") or []]
        for package in (p for finding in systems for p in finding.get("store_packages") or []):
            # a hive that is not where Windows keeps an account's, as a copy in a folder named for another, speaks for no account
            registered.setdefault(package["package"].lower(), set()).add(package["user"] if package.get("profile") else
                                                                         f"an account unknown, in {package['hive']}")
        if unlisted := sorted({user for finding in systems for user in finding.get("store_packages_not_read") or ()}):
            notes.append(f"the packages registered for {len(unlisted)} account(s) could not be read, or not in full ({cli._printable(', '.join(unlisted[:5]))}): "
                         "store_package can say of one of theirs that it is not registered")
        if any(finding.get("store_packages_accounts_left_out") for finding in systems):
            notes.append("more UsrClass.dat files than are read: store_package can say of a package that it is not registered, and it is for one of those accounts")
        accounts_left_out = any(finding.get("programs_accounts_left_out") for finding in systems)
        not_whole = any(finding.get("programs_for_all_not_whole") for finding in systems)
        notes += [f"the programs for all accounts are not all known: {cli._printable(finding['error'])}" for finding in systems
                  if finding.get("programs_for_all_not_whole") and finding.get("error")][:5]
        if any(finding.get("programs_for_all_not_whole") and not finding.get("error") for finding in systems):
            notes.append("the list of the programs for all accounts is not whole (the SOFTWARE hive is damaged there, or has more than are read): one "
                         "that is missing from it is counted in ran_not_installed")
        if accounts_left_out:
            notes.append("more NTUSER.DAT files than are read: a program installed for one of those accounts alone is counted in ran_not_installed")
        if unread := sorted({user for finding in systems for user in finding.get("programs_not_read") or ()}):
            notes.append(f"the NTUSER.DAT of {len(unread)} account(s) could not be read, or not in full, for the programs installed for one account alone "
                         f"({cli._printable(', '.join(unread[:5]))}): such a program is counted in ran_not_installed")
    except Exception as exc:     # not Windows, or a hive not read: said, the column left empty
        uninstall = []
        notes.append(f"the installed programs (Uninstall keys) not read: {cli._printable(failed_because(exc))}")
    log(f"read {sum(LAUNCHED_SHARES[:3])} of 100 (source 4 of 4); reading jump lists")
    apps: dict = {}
    try:
        listed = _ops.run_jumplists(session, _types.SimpleNamespace(**KINDS["jumplists"][1]), lambda m: None)
        for row in listed.rows:
            app = row.get("application") or "unknown AppID"
            if app == "unknown AppID":
                app = f"unknown AppID {row.get('app_id')}"
            got = apps.setdefault(app, {"last": None, "entries": 0, "users": set()})
            got["entries"] += row.get("times") or 1
            got["last"] = later(got["last"], row.get("last_access"))
            if row.get("user"):
                got["users"].add(row["user"])
        heard("jumplists", listed)
        notes.extend("jumplists: " + n.removeprefix("0 rows: ") for n in getattr(listed, "notes", None) or () if norows.NOT_USUAL in n)
    except SystemExit as exc:
        notes.append(f"jump lists not read: {exc}")
        silent.append(("not read", notes[-1]))
    clock: list = []

    def clock_changes() -> tuple[list, str | None]:
        """run_clock_changes' rows, read once and only when a row needs them (it reads whole event logs)."""
        if not clock:
            log("reading the clock changes logged, for a prefetch file made long after the run it records")
            try:
                read = _ops.run_clock_changes(session, _types.SimpleNamespace(**KINDS["clock-changes"][1]),
                                              lambda m: None)
                rows, partly = list(read.rows), read.summary.get("logs_not_read_whole")
                clock.append((rows, "no System or Security event log was found" if not read.summary.get("logs") else
                              "an event log was not read whole" if partly else None))
            except (SystemExit, Exception) as exc:      # noqa: BLE001 - said in the row; the programs are still listed
                clock.append(([], cli._printable(failed_because(exc))))
        return clock[0]

    def rows():
        made, after = [], []
        for_all = [p for p in uninstall if not p.get("user")]
        for got in programs.values():
            ran = bool(got["sources"] & {"prefetch", "userassist", "bam"})
            last, came = None, None
            for value, where in ((got["prefetch_last"], "prefetch"), (got["userassist_last"], "userassist"),
                                 (got["bam_last"], "bam")):
                if value is not None and (last is None or value > last):
                    last, came = value, where
            why = None
            if last is not None and got["prefetch_first"] is not None:
                gap = _seconds_after(got["prefetch_first"], last)      # None: a time that is no date, uncounted
                if gap is not None and gap > 0:
                    after.append(gap)
                    why = _prefetch_made_after(last, got["prefetch_first"], got["first_modified"], clock_changes)
            entry, how = _uninstall_of(got["paths"], got["program"], uninstall)
            if entry and _uninstall_of(got["paths"], got["program"], for_all)[0] is None:
                by_account.add(got["program"])          # run or not: a jump list read below can still say that it ran
            made.append({"program": got["program"], "ran": "yes" if ran else "no run recorded",
                         "uninstall_entry": entry, "uninstall_match": how,
                         "store_package": _packages_of(got["paths"], registered),
                         "last_run": last, "last_run_from": came, "prefetch_runs": got["prefetch_runs"],
                         "prefetch_files": got["prefetch_files"] or None, "prefetch_first": got["prefetch_first"],
                         "userassist_runs": got["userassist_runs"], "bam_last": got["bam_last"],
                         "users": " | ".join(sorted(got["users"])) or None, "shimcache": got["shimcache"] or None,
                         "amcache": got["amcache"] or None, "sources": " ".join(sorted(got["sources"])),
                         "paths": " | ".join(got["paths"]) or None,
                         # how many folders this name ran or was seen from: past 1, the row joins programs from
                         # different folders and its counts are their sum (per_path splits them; the MCP server's
                         # round r1220: whois.exe from D:\ and C:\ read as one program)
                         "folders": len({p.casefold().replace("/", "\\").rsplit("\\", 1)[0]
                                         for p in got["paths"]}) or None,
                         "per_path": _per_path_text(got["per_path"]),
                         "jump_list": None,
                         "note": why if ran else "only the Shimcache or Amcache: a file Windows saw, which is not "
                                                  "a run"})
        for app, got in apps.items():
            # an AppID cdexp computed from an executable's path names that executable: joined to its row (the
            # AppID is the hash of that path, so the match is exact, not by name alone)
            computed = re.search(r"\(computed from (.+\.exe)\)$", app, re.IGNORECASE)
            known = _program_key(computed.group(1)) if computed else None
            row = next((r for r in made if known and _program_key(r["program"]) and
                        _program_key(r["program"])[0] == known[0] and r["sources"] != "jumplists"), None)
            if row is not None:
                row["sources"] = " ".join(sorted(set(row["sources"].split()) | {"jumplists"}))
                row["ran"] = "yes"
                row["jump_list"] = f"{app}: {got['entries']} entries" + (
                    f", last {got['last']}" if got["last"] else "")
                if row["note"] and row["note"].startswith("only the Shimcache"):
                    row["note"] = None
                continue
            # no path to compare, only a name that cdexp has for the AppID: an installed program is its own where it has that very name
            named = app.partition(" (")[0].casefold()
            own = [p for p in uninstall if p["name"].casefold() == named]
            if own and not any(p in for_all for p in own):
                by_account.add(app)
            # every column, empty where a jump list has nothing for it: a missing one stopped the CSV
            made.append({**dict.fromkeys(LAUNCHED_COLUMNS),
                         "uninstall_entry": " | ".join(map(_entry_name, own[:3])) or None,
                         "uninstall_match": "its name, which cdexp has for the AppID: no path was compared" if own else None,
                         "program": app, "ran": "yes", "last_run": got["last"], "last_run_from": "jumplists",
                         "users": " | ".join(sorted(got["users"])) or None,
                         "sources": "jumplists",
                         "note": f"a jump list's program, named by its AppID ({got['entries']} entries): it opened "
                                 f"files; not joined to an executable: its AppID was not computed from one's path"})
        made.sort(key=lambda r: r["last_run"] or "", reverse=True)     # latest run first; none last
        yield from made
        result.summary.update(programs=len(programs), ran=sum(1 for r in made if r["ran"] == "yes"),
                              jump_list_programs=len(apps), **({"left_out": dict(left_out)} if left_out else {}))
        # Ran, and installed by no Uninstall key: listed (the MCP server's round r1219: worked out by hand from the
        # rows, bettercap and SDelete on the Windows 10 image; Burp Suite was named with them, and is installed there for one account); only where Uninstall keys were read
        if not_whole:           # with no program read at all too: the lists below are then not there
            result.summary["programs_for_all_not_whole"] = True
        if uninstall:
            free = [r for r in made if r["ran"] == "yes" and not r["uninstall_entry"]]
            loose = sorted(r["program"] for r in free if r["sources"] != "jumplists")
            apart = sorted(r["program"] for r in free if r["sources"] == "jumplists")
            result.summary["ran_not_compared"] = apart[:MAX_RAN_NOT_INSTALLED]
            result.summary["ran_not_installed"] = loose[:MAX_RAN_NOT_INSTALLED]
            result.summary["programs_not_read"] = unread        # accounts whose own programs can be in that list
            result.summary["programs_accounts_left_out"] = accounts_left_out
            result.summary["programs_for_all_not_whole"] = not_whole
            # the account, and what ran as it, can write such an entry: it takes a program out of ran_not_installed, never out of sight
            claimed = sorted(r["program"] for r in made if r["ran"] == "yes" and r["program"] in by_account)
            result.summary["ran_installed_by_account"] = claimed[:MAX_RAN_NOT_INSTALLED]
            if claimed:
                result.notes.append(
                    f"{len(claimed)} program(s) ran and match only an Uninstall key of one account (summary.ran_installed_by_account"
                    + (f", the first {MAX_RAN_NOT_INSTALLED}" if len(claimed) > MAX_RAN_NOT_INSTALLED else "")
                    + "), not in ran_not_installed: that account, and any program that ran as it, can write such a key, so it is no proof of an installer")
            if apart:
                result.notes.append(
                    f"{len(apart)} program(s) that only a jump list shows were not compared with the Uninstall keys (summary.ran_not_compared"
                    + (f", the first {MAX_RAN_NOT_INSTALLED}" if len(apart) > MAX_RAN_NOT_INSTALLED else "")
                    + "): a jump list has an AppID and no path, and no installed program has the very name that cdexp has for it. That says nothing of whether they were installed")
            if loose:
                result.notes.append(
                    f"{len(loose)} program(s) ran with no Uninstall key matching them (summary.ran_not_installed"
                    + (f", the first {MAX_RAN_NOT_INSTALLED}" if len(loose) > MAX_RAN_NOT_INSTALLED else "")
                    + "): copied in or unpacked, portable, a Microsoft Store package, part of Windows or of another program, or removed after; "
                      "where each ran from is in its paths")
        if after:
            # the MCP server's round r1225: a first run later than the last read as an error. On three images (Windows
            # XP, 7 and 10), 92 of 93 such rows were at most 11 s apart and one 27 s
            long = sum(gap > PREFETCH_WRITTEN_WITHIN for gap in after)
            result.notes.append(
                f"prefetch_first is later than last_run on {len(after)} row(s), by {max(after):.0f} s at most: Windows "
                f"writes a program's prefetch file some seconds after the program starts (about 10 s, sooner if it "
                f"ends first), so for a program run once the file's creation comes after the run it records; "
                f"last_run is the time of the run"
                + (f". {long} of them by more than {PREFETCH_WRITTEN_WITHIN} s, which that delay does not explain"
                   if long else "") + ". Each such row's note says what is known of it")
        if joined_from:
            result.summary["installations"] = joined_from
            result.notes.append(f"the runs of {len(joined_from)} Windows installations or copies of one are added together here: "
                                + ", ".join(cli._printable(place) for place in joined_from[:5])
                                + (f" and {len(joined_from) - 5} more" if len(joined_from) > 5 else "")
                                + "; the rows of `execution` are one for each, and their artifact says which")
        joined = sorted(r["program"] for r in made if (r.get("folders") or 0) > 1)
        result.summary["joined_folders"] = joined[:MAX_RAN_NOT_INSTALLED]
        if joined:
            # said once, by name, not left to a column a call may not ask for (the MCP server's round r1220)
            result.notes.append(
                f"{len(joined)} row(s) join programs of one name from different folders, their counts added "
                f"together: {', '.join(joined[:10])}{' and more' if len(joined) > 10 else ''} (summary."
                f"joined_folders; folders counts them, per_path gives each folder's own sources and runs)")
        result.notes.append(
            "one row per program: executables joined by file name (upper-cased and cut at 29 characters, as Prefetch "
            "cuts it), so programs of one name in different folders are one row (paths lists up to "
            f"{MAX_LAUNCHED_PATHS}); ran is yes where Prefetch, UserAssist or BAM records a run, or a jump list shows "
            "the program opened files (a jump list whose AppID cdexp computed from an executable's path is joined to "
            "it, in jump_list; the others are rows of their own); the Shimcache and Amcache list files Windows saw, which is not a run (on "
            "Windows 8 and later the Shimcache's entries are not executions). last_run is the latest of Prefetch's "
            "last run, UserAssist's and BAM's; prefetch_first is the earliest prefetch file's creation, as a rule "
            "the first run Prefetch kept. Times are UTC. A program run and since cleared from all five leaves no "
            "row: this is what they hold, not every program ever run. uninstall_entry names the installed program "
            "(an Uninstall key) whose folder holds it (its InstallLocation, or with none where its uninstaller is), or whose name begins its file name (an inference, said in "
            "uninstall_match); none where no Uninstall key does: a program that ran with none was removed after, "
            "is portable (never installed), or keeps no folder there"
            + (f"; left out, not .exe files: {dict(left_out)} (shortcuts, folders, GUIDs in UserAssist)"
               if left_out else ""))
        result.notes.extend(notes)

    result = Result("launched", [(c, c.replace("_", " ")) for c in LAUNCHED_COLUMNS], [], {})
    result.rows = rows()
    result.renderers = {"csv": lambda rows, _s: (_csv_line(r) for r in [LAUNCHED_COLUMNS] + [
        [x[c] if x[c] is not None else "" for c in LAUNCHED_COLUMNS] for x in rows]), "json": _jsonl}
    result = _ops.with_clock(session, opts, log, result, ("last_run", "bam_last", "prefetch_first"), "each source",
                             _ops.REGISTRY_ELSEWHERE, "a time in per_path or note is as recorded")
    if left_out:
        silent.append(("left out", f"{sum(left_out.values())} entry(ies) read that name no .exe file: " + ", ".join(
            f"{source} {n}" for source, n in sorted(left_out.items()))))
    return norows.explained(session, result, list, silent)


def run_ps_history(session, opts, log) -> Result:
    """PowerShell's command history (pshistory.py): each PSReadLine history file named, or under each folder named,
    or with none every user's, live and deleted: one row per command, in the file's order, with the program it would
    start and, where Prefetch has that program, its run count and last run times. The history records no times: the
    run times are the PROGRAM's, from any shell or script, set beside the line as candidates (the MCP server's eval
    round r1205: an agent lined them up by hand)."""
    from .. import pshistory

    found, missing = _ops._artifact_files(session, opts, pshistory.HISTORY,
                                     lambda name: name.lower().endswith("_history.txt"))
    log(f"reading {len(found)} history file(s)")
    runs: dict = {}                 # a program's file name, lower case -> {"names", "count", "times"}
    prefetch_note = None
    if found and session.volume.fs_type in ("ntfs", "refs", "fat", "exfat"):
        import types as _types

        from ..gui.analysis import KINDS

        # said, as it is most of the time taken (the MCP server's round r1221: over 60 s on a 564-byte history)
        log("reading Prefetch for the programs' run times (most of this job's time)")
        try:
            for row in _ops.run_prefetch(session, _types.SimpleNamespace(**KINDS["prefetch"][1]), lambda m: None).rows:
                name = str(row.get("executable") or "").lower()
                if not name:
                    continue
                got = runs.setdefault(name, {"names": set(), "count": 0, "times": set()})
                got["names"].add(row["executable"])
                got["count"] += row.get("run_count") or 0
                got["times"].update(t for t in row.get("run_times") or [] if t)
        except (SystemExit, Exception) as exc:
            prefetch_note = f"Prefetch not read, so no run times are given: {cli._printable(failed_because(exc))}"
    problems = []

    def ran(program: str):
        """The Prefetch entries of a program's name: NAME itself, or NAME.exe and NAME.com for a bare name; Prefetch
        cuts a name at 29 characters."""
        wanted = [program] if "." in program else [program + ".exe", program + ".com"]
        hit = [runs[w[:29]] for w in wanted if w[:29] in runs]
        if not hit:
            return None
        return (sorted(n for h in hit for n in h["names"]), sum(h["count"] for h in hit),
                sorted({t for h in hit for t in h["times"]}, reverse=True))

    def rows(result):
        commands = programs = with_runs = 0
        files = []
        whole = True                # every history read in full: else no line is paired with a run
        for (path, deleted), row in sorted(found.items()):
            try:
                if (row["size"] or 0) > pshistory.MAX_HISTORY:
                    raise ValueError(f"{row['size']} bytes, larger than {pshistory.MAX_HISTORY}")
                raw = _ops._read_capped(session, row, pshistory.MAX_HISTORY)
            except Exception as exc:
                problems.append(f"{cli._printable(path)}: not read: {cli._printable(failed_because(exc))}")
                whole = False
                continue
            listed, more = pshistory.commands(raw.decode("utf-8-sig", "replace"))
            if more:
                problems.append(f"{cli._printable(path)}: {more} more command(s) NOT GIVEN: only the first "
                                f"{pshistory.MAX_COMMANDS} of a file are")
                whole = False
            files.append(((path, deleted), row, listed, more))
        # Each program's lines, across the histories: where one history alone runs it, as many times as Prefetch
        # counts runs with each run's time kept (eight at most), its k-th line is most likely its k-th run, both
        # in order. An inference, said; elsewhere none is given (the MCP server's round r1218: every line listed
        # every run, and which went with which was guessed)
        # Keyed by the Prefetch entries a line resolves to ("nmap", "nmap.exe" and a path to it are one program),
        # each source by its path and whether it is deleted (a live and a deleted copy are two), and the line by its
        # place; none at all where a history was not read whole (our commit security review of 83a8f8a4)
        uses: dict = {}
        for source, row, listed, more in files:
            for place, (line, command) in enumerate(listed):
                program, kind = pshistory.program(command)
                found_runs = ran(program) if program and kind == "program" else None
                if found_runs is not None:
                    uses.setdefault(tuple(found_runs[0]), []).append((source, place))
        # which keys share an entry with another, found once by an index of entry -> keys (a scan of every key per
        # line was quadratic in a crafted history's lines: our commit security review of 7a0359fa)
        keys_of: dict = {}
        for key in uses:
            for name in key:
                keys_of.setdefault(name, set()).add(key)
        shared = {key for key in uses if any(len(keys_of[name]) > 1 for name in key)}
        for source, row, listed, more in files:
            path = source[0]
            for place, (line, command) in enumerate(listed):
                program, kind = pshistory.program(command)
                seen = ran(program) if program and kind == "program" else None
                likely = why = None
                if seen is not None and not whole:
                    why = "a history was not read whole, so no line is paired with a run"
                if seen is not None and whole:
                    mine = uses.get(tuple(seen[0]), [])
                    times = sorted(seen[2])
                    # no other set of entries sharing one with these ("nmap" can be NMAP.EXE and NMAP.COM, "nmap.exe"
                    # NMAP.EXE alone): their lines would be runs of the same entries, uncounted here (our commit
                    # security review of 5306a5a3)
                    overlapping = tuple(seen[0]) in shared
                    if not overlapping and len({s for s, _ in mine}) == 1 and len(mine) == seen[1] == len(times):
                        k = mine.index((source, place))
                        likely = (f"{times[k]}: an inference, as this is its {k + 1} of {len(mine)} lines in the "
                                  f"only history that runs it, and Prefetch counts {len(times)} runs, each time kept")
                    else:
                        # why not, in the counts' own terms (the MCP server's round r1221: the 4th nmap line had no
                        # likely run and no word of why)
                        why = ("its Prefetch entries share a name with another form of this program, whose lines "
                               "are not counted here" if overlapping else
                               f"{len({s for s, _ in mine})} histories run it: which line was which run is not known"
                               if len({s for s, _ in mine}) > 1 else
                               f"{len(mine)} lines run it, Prefetch counts {seen[1]} runs: more lines than runs (a "
                               f"line whose program did not start, or ran while Prefetch was off or before its "
                               f"file was made)" if len(mine) > seen[1] else
                               f"{len(mine)} lines run it, Prefetch counts {seen[1]} runs: more runs than lines (it "
                               f"was also started from elsewhere)" if len(mine) < seen[1] else
                               f"Prefetch counts {seen[1]} runs but keeps {len(times)} of their times (eight at "
                               f"most)")
                note = None
                if len(command) > pshistory.MAX_COMMAND:
                    note = f"the command is {len(command)} characters: the first {pshistory.MAX_COMMAND} are given"
                    command = command[:pshistory.MAX_COMMAND]
                commands += 1
                programs += kind == "program"
                with_runs += seen is not None
                yield {"history": path, "user": pshistory.account(path), "deleted": bool(row["deleted"]),
                       "history_modified": _ns_text(row["mtime"]), "line": line, "command": command,
                       "first_word": kind, "program": program,
                       "prefetch_executables": seen[0] if seen else None,
                       "prefetch_run_count": seen[1] if seen else None,
                       "prefetch_run_times": seen[2] if seen else None, "likely_run": likely,
                       "why_no_likely_run": why, "note": note}
        result.summary.update(files=len(found), commands=commands, programs=programs, with_run_times=with_runs,
                              problems=len(problems))
        result.notes.append(
            f"{len(found)} history file(s), {commands} command(s); the history records NO times: history_modified "
            f"is when the file's last line was written (the file's own modified time, UTC), and nothing dates the "
            f"lines before it; a file's lines are in the order they were entered")
        result.notes.append(
            "prefetch_run_times are the PROGRAM's last runs (Prefetch keeps eight, newest first, UTC), whoever or "
            "whatever started it: candidates for when a line ran, never the line's own time; a line with no run "
            "times ran no program Prefetch has (a cmdlet, an alias, a program that never started, or Prefetch off)")
        if prefetch_note:
            result.notes.append(prefetch_note)
        result.notes.extend(_ops.not_read_paths(session, missing))
        result.notes.extend(problems)

    return norows.explained(session, _simple_result("ps-history", PS_HISTORY_COLUMNS, rows), lambda: [
        Looked("PowerShell history files", len(found), problems, missing=missing, places=opts.path or None)])


def _latest_before(found: list, asked: list) -> list:
    """For each (record, old, new) of `asked`: the latest time at or before `old`, `new` itself aside (None: nothing
    aside), among the times of the (record, time) pairs of `found` before `record`; None where there is none. One pass
    from the end, taking out each time as the last record to have it is passed (`below` then leads past it), so the
    whole is O((found + asked) log found): each set-back looking through every boot and every change of its log was
    quadratic, and so was a sorted list with each time inserted (its bytes moved, for times in falling order)."""
    found = sorted(found)
    values = sorted({at for _, at in found})
    place = {at: k for k, at in enumerate(values, 1)}
    left = [0] * (len(values) + 1)              # how many pairs still hold each time
    for _, at in found:
        left[place[at]] += 1
    below = list(range(len(values) + 1))        # each time's own place, or one before it once it is out; 0: none

    def last(k):
        while below[k] != k:
            below[k] = below[below[k]]
            k = below[k]
        return k

    out: list = [None] * len(asked)
    kept = len(found)
    for i in sorted(range(len(asked)), key=lambda i: asked[i][0], reverse=True):
        record, old, new = asked[i]
        while kept and found[kept - 1][0] >= record:
            kept -= 1
            k = place[found[kept][1]]
            left[k] -= 1
            if not left[k]:
                below[k] = k - 1
        k = last(bisect.bisect_right(values, old))
        if k and values[k - 1] == new:
            k = last(k - 1)
        out[i] = values[k - 1] if k else None
    return out


def _count_after(records: list, asked: list) -> list[int]:
    """For each (first, low, high, _) of `asked`: how many of `records` (record number, UTC ns), in record order, from
    index `first` on, have a time from low to high. One pass from the end, inserting each record's time into a
    Fenwick tree over the distinct times, so the whole is O((records + asked) log records)."""
    import bisect

    values = sorted({at for _, at in records})
    tree = [0] * (len(values) + 1)

    def add(at):
        i = bisect.bisect_left(values, at) + 1
        while i <= len(values):
            tree[i] += 1
            i += i & -i

    def upto(i):                # how many inserted times are among values[:i]
        total = 0
        while i > 0:
            total += tree[i]
            i -= i & -i
        return total

    out = [0] * len(asked)
    inserted = len(records)
    for k in sorted(range(len(asked)), key=lambda k: asked[k][0], reverse=True):
        first, low, high = asked[k][:3]
        while inserted > first:
            inserted -= 1
            add(records[inserted][1])
        out[k] = upto(bisect.bisect_right(values, high)) - upto(bisect.bisect_left(values, low)) if low <= high else 0
    return out


def _clock_runs(records: list, numbers: list, starts: list, sets: list) -> tuple[list, dict]:
    """One log read in its record order: (the stretches its clock ran after a large change set it, what each start says).

    A stretch is {from, until, last, ended, by, change}: from the change's new time to the next boot ("boot"), the next
    large change ("change", which `by` is) or the log's last record ("log end"); `last`, its last record's time. Each
    start's time gives (floor, last): the latest time a clock that had been set reached before that boot, which the
    boot, being later, cannot really have been before; and the last record's time before the next boot or change. `records`: sorted (number, UTC ns), and
    `numbers` their numbers; `starts`: (number, UTC ns, kind); `sets`: (number, old, new, change). Read once, so linear
    in the log after the sort."""
    marks = sorted([(record, 0, at, None, kind) for record, at, kind in starts]
                   + [(record, 1, new, old, change) for record, old, new, change in sets], key=lambda m: m[:2])
    stretches, said = [], {}
    floor = opened = booted = None      # opened: the stretch being read; booted: this boot's first start, on its clock now
    kinds: set = set()
    mine: list = []                     # this boot's start times, whose last record is not known yet
    last = None

    def close(ended, until, by=None):
        nonlocal opened
        if opened is not None:
            times = [t for t in (until, opened["last"], opened["from"]) if t is not None]
            opened.update(until=max(times) if ended != "change" else until, ended=ended, by=by)
            stretches.append(opened)
            opened = None

    for k, (record, is_set, at, old, what) in enumerate(marks):
        if is_set:
            for start in mine:
                said[start] = (said[start][0], last)
            mine = []
            # one that set a clock back below what the clock before had reached says that one was wrong
            floor = at if floor is None or at < floor else max(floor, at)
            close("change", old, what)
            opened = {"from": at, "last": None, "change": what}
            if booted is not None:
                booted += at - old
        elif booted is None or what in kinds or abs(at - booted) > BOOT_EVENTS_NS:
            close("boot", at)
            for start in mine:
                said[start] = (said[start][0], last)
            booted, kinds, mine, last = at, {what}, [at], None
            said.setdefault(at, (floor, None))
        else:                                       # another start event of the same boot (6005, then Kernel-General 12)
            kinds.add(what)
            said.setdefault(at, (said[mine[0]][0] if mine else None, None))
            mine.append(at)
        # the records from this mark to the next; a boot's own first records can come before its start event
        upto = marks[k + 1] if k + 1 < len(marks) else None
        lo = bisect.bisect_left(numbers, record)
        hi = bisect.bisect_left(numbers, upto[0]) if upto is not None else len(records)
        for number, when in records[lo:hi]:
            ahead = (upto is not None and not upto[1] and number >= upto[0] - BOOT_START_WITHIN
                     and 0 <= upto[2] - when <= BOOT_EVENTS_NS)
            if ahead:
                continue
            if opened is None:
                last = when if last is None else max(last, when)
            else:
                opened["last"] = when if opened["last"] is None else max(opened["last"], when)
                floor = max(floor, when)
    for start in mine:
        said[start] = (said[start][0], last)
    close("log end", None)
    return stretches, said


MATCH_BOOTS = 8         # boots of another log near one's time that are looked at, on each side


def _boots_in_order(boots: list, logs: dict) -> tuple[list, dict]:
    """(each boot's start events' times, in the order the machine started; {log path: ([record], [boot index])}).
    A log writes its records in order, and a boot on a wrong clock has a time before or after its neighbours': taken by
    time, a session was given another's end and check_times named a different session, and two boots on clocks minutes
    apart were one. In a log, a start event is the boot's before it where that has none of its kind yet and it is within
    BOOT_EVENTS_NS or BOOT_START_WITHIN records of it. The log with the most boots gives the order; another's boot is
    the one nearest in time there, else it comes after the one before it in its own log, or before the one after it.
    `boots`: every start's time; one in no log's records goes by its time. `logs`: log path -> [(record number,
    UTC ns, kind)] of its start events."""
    found: dict = {}                    # log path: its boots, each [(record, UTC ns, kind)]
    for path, starts in logs.items():
        own: list = []
        for start in sorted((s for s in starts if s[0] is not None and s[1] is not None), key=lambda s: s[0]):
            boot = own[-1] if own else None
            if boot and all(start[2] != kind for _, _, kind in boot) and (
                    start[0] - boot[-1][0] <= BOOT_START_WITHIN or abs(start[1] - boot[0][1]) <= BOOT_EVENTS_NS):
                boot.append(start)
            else:
                own.append([start])
        if own:
            found[path] = own
    groups: list = []                   # each boot's start times
    order: list = []                    # their indices, in order
    places: dict = {}

    def merge(sequence, have):
        """The order with `sequence`'s boots not in it yet: each after the one before it there."""
        nonlocal order
        lead, waiting, before, after = None, [], None, {}
        for group in sequence:
            if group in have:
                lead = group if before is None else lead
                before = group
            elif before is None:
                waiting.append(group)
            else:
                after.setdefault(before, []).append(group)
        merged = [] if lead is not None else waiting
        for group in order:
            merged.extend(waiting if group == lead else ())
            merged.append(group)
            merged.extend(after.get(group, ()))
        order = merged

    for path, own in sorted(found.items(), key=lambda f: -len(f[1])):
        near = sorted((at, group) for group, times in enumerate(groups) for at in times)
        have, taken, sequence = set(order), set(), []
        for boot in own:
            times = [at for _, at, _ in boot]
            i = bisect.bisect_left(near, (times[0], -1))
            close = [(abs(at - times[0]), group) for at, group in near[max(0, i - MATCH_BOOTS):i + MATCH_BOOTS]
                     if group not in taken and abs(at - times[0]) <= BOOT_EVENTS_NS]
            if close:
                group = min(close)[1]
                groups[group].extend(times)
            else:
                group = len(groups)
                groups.append(times)
            taken.add(group)
            sequence.append(group)
        places[path] = ([boot[0][0] for boot in own], sequence)
        merge(sequence, have)
    near = sorted((at, group) for group, times in enumerate(groups) for at in times)
    known = {at for at, _ in near}
    have, last = set(order), None
    for at in sorted(set(boots) - known):
        i = bisect.bisect_left(near, (at, -1))
        close = [(abs(other - at), group) for other, group in near[max(0, i - 1):i + 1]
                 if abs(other - at) <= BOOT_EVENTS_NS]
        if close:
            groups[min(close)[1]].append(at)
        elif last is not None and at - groups[last][0] <= BOOT_EVENTS_NS:
            groups[last].append(at)
        else:
            last = len(groups)
            groups.append([at])
    if len(groups) > len(have):
        merge(sorted(range(len(groups)), key=lambda g: min(groups[g])), have)
    index = {group: i for i, group in enumerate(order)}
    return [groups[g] for g in order], {path: (records, [index[g] for g in sequence])
                                        for path, (records, sequence) in places.items()}


def _clock_sessions(boots: list, bigs: list, known: dict | None = None, logs: dict | None = None) -> list:
    """One row per session, from a boot to the next (the MCP server's round r1218: 18 verdict lines, some read as
    contradicting each other, where a report wanted "boot, offset at boot, corrected or not"): its large changes
    logged in it, the first one's offset as the offset at boot ("fast": the clock was set back, so times before it
    read late), and for a session with none logged, the offset the other sessions' first corrections agree on (two or
    more within a minute), offered as an estimate, never measured. `bigs`: (old, new, change) of each large change,
    once. Boot times are as logged, on the clock of their session. Each session's changes found by bisection.
    `known`: boot time -> what each log says of it (_clock_runs): an estimate that would put a boot before a time the
    set clock had already reached is wrong, and is not offered (2026-12-23: on the Windows 10 image it moved the
    whole last session two hours back, to before the change that set the clock 81 s earlier).
    `logs`: each log's start events with their record numbers: the sessions are in that order, each until the boot the
    log has next, whose time, on its own clock, can be before this one's; a change is in the session its own log's
    records put it in. Without them, all by time."""
    known = known or {}
    # one boot logs several start events seconds apart (Kernel-General 12, EventLog 6005, Security 4608): one boot
    # (on the Data Leakage PC each boot was three sessions)
    events_of, places = _boots_in_order(boots, logs or {})
    system = {at for starts in (logs or {}).values() for _, at, kind in starts if kind == "system start"}
    # the system's own start, where a log has it: the event log's own can be stamped by a clock not set yet
    boots = [min([at for at in times if at in system] or times) for times in events_of]
    by_time = sorted((at, i) for i, at in enumerate(boots))
    changes_of: dict = {}           # boot index: its changes
    for old, new, c in sorted(((old, new, c) for old, new, c in bigs if old is not None and new is not None),
                              key=lambda t: (t[0], t[1])):
        records, groups = places.get(c.get("log"), ((), ()))
        at = bisect.bisect_right(records, c["record"]) if c.get("record") is not None else 0
        # one its log has no boot before, by its time
        i = 0 if at else bisect.bisect_right(by_time, (old, len(boots)))
        group = groups[at - 1] if at else by_time[i - 1][1] if i else None
        if group is not None:
            changes_of.setdefault(group, []).append((old, new, c))
    for mine in changes_of.values():        # as logged: after a clock was set back, the next change can read earlier
        if len({c.get("log") for _, _, c in mine}) == 1 and all(c.get("record") is not None for _, _, c in mine):
            mine.sort(key=lambda t: t[2]["record"])
    out, measured = [], []
    first_old: list = []            # each session's first large change's old time, kept as it is built
    for i, start in enumerate(boots[:MAX_CLOCK_SESSIONS]):
        end = boots[i + 1] if i + 1 < len(boots) else None
        mine = changes_of.get(i, [])
        corrections = [{"at": _ns_text(old), "seconds": round(abs(old - new) / 1e9),
                        "clock_was": "fast" if new < old else "slow",
                        "by": f"{c['source']} (record {c['record']})"} for old, new, c in mine[:MAX_CLOCK_SESSIONS]]
        first_old.append(mine[0][0] if mine else None)
        if mine:
            measured.append(mine[0][0] - mine[0][1])        # positive: the clock was fast
        out.append({"boot": _ns_text(start), "until": _ns_text(end) if end is not None else None,
                    "corrections": corrections,
                    "offset_at_boot": (f"{corrections[0]['seconds']} s {corrections[0]['clock_was']}, until "
                                       f"{corrections[0]['at']}") if corrections else
                    "not known: no correction logged"})
        if end is not None and end < start:     # said in the row: read alone, it looked like a mistake
            out[-1]["until_earlier_seconds"] = math.ceil((start - end) / 1e9)
        # the last time its records show, on the clock it ended on
        ended = mine[-1][2].get("_set") if mine else None
        last = (ended["last"] if ended and ended["ended"] != "change" else None) if mine else \
            _at_boot(events_of[i], known)[1]
        if last is not None:
            out[-1]["last_logged"] = _ns_text(last)
    if len(measured) >= 2:
        measured.sort()
        middle = measured[len(measured) // 2]
        agree = [m for m in measured if abs(m - middle) <= SESSION_OFFSET_AGREE_NS]
        if len(agree) >= 2:
            seconds = round(sum(agree) / len(agree) / 1e9)
            within = max(1, *(math.ceil(abs(m / 1e9 - seconds)) for m in agree))
            for i, row in enumerate(out):
                if row["corrections"]:
                    continue
                reached = _at_boot(events_of[i], known)[0]
                if reached is not None and boots[i] - seconds * 10**9 + SESSION_OFFSET_AGREE_NS < reached:
                    over = (boots[i] - reached) / 1e9
                    row["offset_at_boot"] = (f"not known: no correction logged; not the other sessions' {abs(seconds)} s "
                                             f"fast, as a clock a logged change had set already read "
                                             f"{_ns_text(reached)} before this boot: "
                                             + (f"at most {math.ceil(over)} s fast" if over >= 0 else
                                                f"at least {int(-over)} s slow, if that change set it right"))
                    row["most_fast_seconds"] = math.ceil(over)      # negative: the clock was that slow, at least
                    row["set_clock_read"] = _ns_text(reached)
                    continue
                row["estimate_seconds"] = seconds       # positive: the clock was fast
                row["estimate_within_seconds"] = within
                row["estimate"] = (f"about {abs(seconds)} s {'fast' if seconds > 0 else 'slow'}, as {len(agree)} "
                                   f"of the {len(measured)} corrected sessions were at their boot (to within {within} s): "
                                   f"an estimate, not measured in this session")
    # one verdict per session, in a few words (the MCP server's round r1221: 8 runs found the verdicts long or
    # self-contradicting; a change made seconds after boot read as "written on a clock 18002 s slow"): a first
    # correction within SET_AT_BOOT_NS of the boot is the clock set at boot, its records after it on the right clock
    for i, row in enumerate(out):
        first = row["corrections"][0] if row["corrections"] else None
        if first is not None:
            # the value kept as the row was built: a search of every change by its text, for each session, was
            # quadratic in the changes (the commit security review of a518983c)
            if 0 <= first_old[i] - boots[i] <= SET_AT_BOOT_NS:
                row["verdict"] = (f"set {'forward' if first['clock_was'] == 'slow' else 'back'} {first['seconds']} s "
                                  f"at boot ({first['at']}): its times after that on the corrected clock")
            else:
                row["verdict"] = (f"{first['seconds']} s {first['clock_was']} from boot until {first['at']}, then "
                                  f"corrected")
        elif row.get("estimate"):
            row["verdict"] = "estimated " + row["estimate"].split(",")[0] + " (no correction logged)"
        elif "most_fast_seconds" in row:
            most = row["most_fast_seconds"]
            row["verdict"] = ("unknown: no correction logged, " + (f"at most {most} s fast" if most >= 0 else
                                                                   f"at least {-most} s slow")
                              + " by the clock set before it")
        else:
            row["verdict"] = "unknown: no correction logged"
    return out


def _at_boot(starts: list, known: dict) -> tuple[int | None, int | None]:
    """Of a boot's start events: (the latest time a set clock had reached before it, the last record's time before the
    next boot). The first only where every log that has a set clock before one of them has it before each: two boots
    can have read the same time, one of them before the clock was set."""
    logs: dict = {}
    for at in starts:
        for path, floor, last in known.get(at, ()):
            logs.setdefault(path, []).append((floor, last))
    floors = [min(f for f, _ in found) for found in logs.values() if all(f is not None for f, _ in found)]
    lasts = [last for found in logs.values() for _, last in found if last is not None]
    return max(floors) if floors else None, max(lasts) if lasts else None


def _written_late(records: list, i: int, services: list, kernels: list) -> tuple | None:
    """The boot's own start record, where the step back to records[i] reads as only the order the event log service
    wrote in: it writes its own start (6005, 6013), then the records of the session before that waited for it, then
    the boot's, Kernel-General 12 first, stamped before its own start. So: the earlier record is the service's start
    or just after it; that boot's 12 comes later in the log, before the service's next start, stamped within
    BOOT_EVENTS_NS before the step's high end; and every record between carries on the session before: stamped before
    that 12, and no more than UNLOGGED_STEP_NS before the last record the log had before the service started (the
    commit security review of 88f2d4a5). (its record, its time, True); False where the log begins at this start, so
    that there is no session before to compare with: not known, rather than either. `records`, `services`, `kernels`: [(record, UTC ns)] sorted."""
    (r1, t1), (r2, _) = records[i - 1], records[i]
    s = bisect.bisect_right(services, (r1, float("inf"))) - 1
    if s < 0 or r1 - services[s][0] > SERVICE_START_RECORDS:
        return None
    k = bisect.bisect_right(kernels, (r2, float("inf")))
    if k == len(kernels) or (s + 1 < len(services) and kernels[k][0] > services[s + 1][0]):
        return None
    record, at = kernels[k]
    if not (at <= t1 and t1 - at <= BOOT_EVENTS_NS):
        return None
    # the last record of the session before: past the service's own beside its 6005 (6009, the version)
    before = bisect.bisect_left(records, services[s]) - 1
    own = before - SERVICE_START_RECORDS
    while before >= 0 and before > own and abs(records[before][1] - services[s][1]) <= 5 * 10**9:
        before -= 1
    low = records[before][1] - UNLOGGED_STEP_NS if before >= 0 else float("-inf")
    # one boot's 12 is looked for from one step, so each record is passed once
    for j in range(i, len(records)):    # by index: an islice walks to i first, for every boot of the log
        number, when = records[j]
        if number >= record:
            return record, at, before >= 0
        if not low <= when < at:
            return None
    return None


def _last_session(starts: dict, stops: dict, resets: dict, unplaced: list) -> dict | None:
    """The last session as the log's own record order gives it (a clock set back makes the latest boot by time an
    earlier one, or puts it after the shutdown): its boot, the last time in it the clock was set (a large change, or
    the log's records stepping back, explained or not), from which one clock ran to the end, and the shutdown logged
    after both, with no start after it. The first three: log path to its [(record, UTC ns)], uncapped. The System log's
    where it has any. `unplaced`: (log path, record, what, the other log's (path, record) of it) of what set the clock:
    named where it has no place in this log's order and may be of its last session: in another log's own last session,
    or that log has no start to tell by, with no record of it in this session here; or with no record number or time
    in any log (the commit security reviews of 51938fdf and the commit after)."""
    path = next((p for p in starts if p.lower().endswith("/system.evtx")), None) or next(iter(starts), None)
    if path is None:
        return None
    mine = sorted(starts[path])
    first = len(mine) - 1               # one boot's several start events, seconds apart: from the first of them
    while first and abs(mine[-1][1] - mine[first - 1][1]) <= BOOT_EVENTS_NS:
        first -= 1
    record, boot = mine[first]
    after = max((r for r in resets.get(path, []) if r[0] > record), default=None)
    past = max(mine[-1][0], after[0] if after else 0)
    stop = max((r for r in stops.get(path, []) if r[0] > past), default=None)
    last_start = {other: max(r for r, _ in found) for other, found in starts.items()}
    elsewhere = next((what for other, number, what, twin in unplaced
                      if number is None or (other != path and number > last_start.get(other, -1)
                                            and not (twin and twin[0] == path and (twin[1] or 0) > record))), None)
    return {"boot": _ns_text(boot), "clock_set": _ns_text(after[1]) if after else None,
            "shutdown_logged": _ns_text(stop[1]) if stop else None, "clock_set_elsewhere": elsewhere, "log": path}


CLOCK_LOGS = re.compile(r"(?i)^/windows/system32/winevt/logs/(?:system|security)\.evtx$")
CLOCK_LOG_NAMES = ("/system.evtx", "/security.evtx")


def run_clock_changes(session, opts, log) -> Result:
    """Each change of the system clock Windows logged: the System log's Kernel-General event 1 (the old and new time,
    the reason) and the Security log's event 4616 (the process and account that changed it)."""
    import datetime as _dt

    from .. import evtx

    asked = _ops.times_to_check(getattr(opts, "check_times", None))
    index = session.index
    wanted = {("microsoft-windows-kernel-general", 1): "System log, Kernel-General 1",
              ("microsoft-windows-security-auditing", 4616): "Security log, 4616"}
    logs = []
    for name in ("System.evtx", "Security.evtx"):
        row = index.lookup(f"{EVTX_DEFAULT}/{name}")
        if row is not None and row["kind"] == "file":
            logs.append(row)
    log(f"reading {len(logs)} event log(s)")
    problems: list = []

    def ns(value):
        if isinstance(value, _dt.datetime):
            moment = value if value.tzinfo else value.replace(tzinfo=_dt.timezone.utc)
            return int(moment.timestamp()) * 1_000_000_000 + moment.microsecond * 1000
        try:
            return cli._when(str(value)) if value else None
        except SystemExit:
            return None

    def rows(result):
        import bisect

        found = large = 0
        capped = False
        changes: list = []
        events: list = []               # (UTC ns, what, event ID) of logons, logoffs, startups and shutdowns
        written: dict = {}              # log path: [(record number, UTC ns)] of every record, for logged_again
        unread: list = [f"{EVTX_DEFAULT}/{name}" for name in ("System.evtx", "Security.evtx")     # not there, not
                        if f"{EVTX_DEFAULT}/{name}".lower() not in {r["path"].lower() for r in logs}]  # read, or in part
        starts_seen: dict = {}          # log path: [(record number, UTC ns)] of every start, and of every shutdown:
        stops_seen: dict = {}           # uncapped, as `events` drops the later ones, the last session's
        marked: dict = {}               # log path: [(record number, UTC ns, kind)] of every start: see _clock_runs
        services: dict = {}             # log path: [(record number, UTC ns)] of the event log service's starts, and
        kernels: dict = {}              # of Kernel-General 12, the boot's: see _written_late
        for row in logs:
            try:
                data = _ops._read_capped(session, row, evtx.MAX_EVTX)
                told: list = []
                records = list(evtx.read(data, told))
                # each of the reader's notes with the log it is about (the MCP server's round r1112: "chunk 2 ..."
                # named no log, with several logs read)
                problems.extend(f"{cli._printable(row['path'])}: {t}" for t in told if t != evtx.DIRTY_NOTE)
                problems.extend(t for t in told if t == evtx.DIRTY_NOTE and t not in problems)
                if evtx.read_in_part(told):
                    unread.append(row["path"])
            except Exception as exc:
                problems.append(f"{cli._printable(row['path'])}: not read: {cli._printable(failed_because(exc))}")
                unread.append(row["path"])
                continue
            # every record, uncapped (they are all in memory already): a cap would drop the later ones, which are the
            # ones that show a stretch run again, and a stretch would read as not run again (the commit security review)
            written[row["path"]] = [(rec.record, ns(rec.time_created)) for rec in records
                                    if rec.time_created is not None]
            for rec, _, part in evtx.with_linked_logon(records):
                key = ((rec.provider or "").lower(), rec.event_id)
                if WINDOW_EVENTS.get(key) in STARTS | STOPS and rec.time_created is not None and rec.record is not None:
                    seen = starts_seen if WINDOW_EVENTS[key] in STARTS else stops_seen
                    seen.setdefault(row["path"], []).append((rec.record, ns(rec.time_created)))
                    if seen is starts_seen:
                        marked.setdefault(row["path"], []).append((rec.record, ns(rec.time_created), WINDOW_EVENTS[key]))
                    own = {"event log started": services, "system start": kernels}.get(WINDOW_EVENTS[key])
                    if own is not None:
                        own.setdefault(row["path"], []).append((rec.record, ns(rec.time_created)))
                if key in WINDOW_EVENTS and rec.time_created is not None:
                    if len(events) < _ops.MAX_WINDOW_EVENTS:
                        events.append((ns(rec.time_created), SECOND_RECORD if part == "second" else WINDOW_EVENTS[key],
                                       rec.event_id, row["path"], rec.record))
                    else:
                        capped = True
                source = wanted.get(key)
                if source is None:
                    continue
                d = rec.data
                old, new = ns(d.get("OldTime") or d.get("PreviousTime")), ns(d.get("NewTime"))
                jump = round((new - old) / 1e9, 3) if old is not None and new is not None else None
                big = jump is not None and abs(jump) > CLOCK_JUMP
                found += 1
                large += big
                changes.append(({"logged": rec.time_created.strftime("%Y-%m-%dT%H:%M:%S.%fZ") if rec.time_created
                                 else None, "old_time": _ns_text(old), "new_time": _ns_text(new),
                                 "jump_seconds": jump, "large": big, "wrong_since": None, "logged_again": None,
                                 "already_past_old": None, "slow_since": None, "stamped_early": None,
                                 "past_old_by": None,
                                 "events_in_window": None, "also_in": None,
                                 "source": source,
                                 "reason": d.get("Reason"), "process": d.get("ProcessName"),
                                 "user": d.get("SubjectUserName"), "log": row["path"], "record": rec.record,
                                 "basis": _ops.BY_LOG, "explained_by": None, "explained_record": None,
                                 "explained_log": None},
                                old, new))
        # Steps back no change explains: a log writes its records in order, so a later record stamped well before the
        # one before it means the clock was set back between them with no change logged, as a VM's time sync does at
        # boot after a session that ran fast (the MCP server's rounds r1212 and r1214: "sessions with no logged
        # correction"). An inference from record order, said as one; a logged change near it explains it.
        # only a logged set-back to about then explains a step (the commit security review of 1f082e16: any logged
        # change near it did, so one crafted record hid a step); and an explained step is still listed, said so
        set_backs = sorted(((new, c, old) for c, old, new in changes
                            if new is not None and old is not None and new < old and c["large"]), key=lambda t: t[0])
        by_record = {(c["log"], c["record"]): c for _, c, _ in set_backs if c["record"] is not None}
        # Large forward corrections by the time they were made (old): a boot's step back can be the next session
        # starting slow, set right later (the MCP server's round r1219: W10's 04-30 00:51 to 04-29 19:58 step read as
        # "the session before ran fast", while that session was set forward 18002 s at 00:58:42)
        set_forwards = sorted(((old, new, c) for c, old, new in changes
                               if new is not None and old is not None and new > old and c["large"]),
                              key=lambda t: t[0])
        forward_olds = [old for old, _, _ in set_forwards]

        def boot_at(path, r2, t2):
            """Which of this log's starts the records from r2 on begin with (its index in starts_by_log), or None.
            Windows 10's Security log has 14 to 22 records of the boot's first processes before its own start, 4608."""
            mine = starts_by_log.get(path, [])
            i = bisect.bisect_left(mine, (r2, float("-inf")))
            near = i < len(mine) and (mine[i][0] < r2 + 5 or mine[i][0] <= r2 + BOOT_START_WITHIN
                                      and 0 <= mine[i][1] - t2 <= BOOT_EVENTS_NS)
            return i if near else None

        def slow_start(path, r2, t1, t2):
            """The first forward correction after t2 that the step fits: logged in the step's own log after the boot
            and before that log's next start (the commit security review of f1512feb: one from anywhere, or after a
            later boot, matched), its jump at least the step and no more than a day over it (the time the machine was
            off). (correction, jump s, off s) or None."""
            # the log's next boot: a start record past this boot's own start events (one boot logs several within
            # BOOT_EVENTS_NS of each other, Kernel-General 12 and EventLog 6005 among them); each log's starts sorted
            # once, looked up by bisection (the commit security review of 24986eb5: re-sorted on every step)
            mine = starts_by_log.get(path, [])
            i = boot_at(path, r2, t2)
            if i is None:
                return None
            own = mine[i][1]
            j = i
            while j < len(mine) and mine[j][1] - own <= BOOT_EVENTS_NS:
                j += 1
                if j - i > _ops.MAX_STEP_CANDIDATES:     # a boot of countless start events: no next one looked for
                    return None
            next_start = mine[j][0] if j < len(mine) else None
            at, looked = bisect.bisect_left(forward_olds, t2), 0
            while at < len(set_forwards) and set_forwards[at][0] - t2 <= SLOW_START_WITHIN_NS:
                old, new, c = set_forwards[at]
                at += 1
                looked += 1
                if looked > _ops.MAX_STEP_CANDIDATES:    # candidates looked through, at most (as for set-backs)
                    return None
                if c["log"] != path or c["record"] is None or c["record"] <= r2 or \
                        (next_start is not None and c["record"] >= next_start):
                    continue
                off = (new - old) - (t1 - t2)
                if 0 <= off <= SLOW_START_OFF_NS:
                    return c, round((new - old) / 1e9), round(off / 1e9)
                return None         # the first in the session decides: a later one is another change
            return None
        # The records of one set-back together, whichever log has them (the same old and new time within CLOCK_SAME_NS):
        # `made` by its new time, each [new, old, its first record, log path: its record numbers there]. Worked out once,
        # before any step takes one: looked up as steps used them up, a second copy could explain a second step, and
        # each look was a search (the commit security review of 78ec5d21)
        made, near = [], {}
        for new, change, old in set_backs:
            cell = (new // CLOCK_SAME_NS, old // CLOCK_SAME_NS)
            one = next((g for dn in (-1, 0, 1) for do in (-1, 0, 1)
                        if (g := near.get((cell[0] + dn, cell[1] + do))) is not None
                        and abs(g[0] - new) <= CLOCK_SAME_NS and abs(g[1] - old) <= CLOCK_SAME_NS), None)
            if one is None:
                one = [new, old, change, {}]
                made.append(one)
                near.setdefault(cell, one)
            numbers = one[3].setdefault(change["log"], [])      # kept with none too: see at_step
            if change["record"] is not None:
                numbers.append(change["record"])
        for one in made:
            for found_records in one[3].values():
                found_records.sort()
        made_new = [one[0] for one in made]
        made_at = {(path, number): k for k, one in enumerate(made) for path, found_records in one[3].items()
                   for number in found_records}
        # each set-back explains one step of a log at most: following[path][k] leads past the used ones (path-halved),
        # so a log of many set-backs to one time is not looked through again for every step (the commit security
        # review of ace078ff: the used ones were rescanned, quadratic)
        following = {path: list(range(len(made) + 1)) for path in written}

        def unused(k, path):
            after = following[path]
            while after[k] != k:
                after[k] = after[after[k]]
                k = after[k]
            return k

        def at_step(k, path, r1, r2):
            """Whether this log's own record of the set-back, where it has one, is at the step: one logged before it
            or long after it did not make it, another did (the commit security reviews of 64f43afb and 78ec5d21).
            Windows writes a change's record a few after the first at the new time."""
            own = made[k][3].get(path)
            if own is None:
                return True
            # a record of it here with no number has no place, so it explains no step (the commit security review of
            # bc64b126)
            n = bisect.bisect_left(own, r1)
            return n < len(own) and own[n] <= r2 + CHANGE_RECORD_WITHIN
        capped_candidates = 0
        starts_by_log: dict = {}
        for e in events:
            if e[1] in STARTS and e[4] is not None and e[0] is not None:
                starts_by_log.setdefault(e[3], []).append((e[4], e[0]))
        for listed_starts in starts_by_log.values():
            listed_starts.sort()
        unlogged = 0
        resets: dict = {}               # log path: [(record, UTC ns the clock was set to)]: see _last_session
        written_late = first_boots = 0
        unplaced: list = []             # (log path, record, what, the other log's record of it): see _last_session
        steps: list = []                # rows of their own, after the logged changes, kept out of their reckoning
        for path, records_times in written.items():
            ordered_rt = sorted((rn, t) for rn, t in records_times if rn is not None and t is not None)
            # steps listed, explained, not, and written late (None): each kind its own cap
            listed = {True: 0, False: 0, None: 0}
            unlisted = {True: 0, False: 0, None: 0}
            service_starts, kernel_starts = sorted(services.get(path, [])), sorted(kernels.get(path, []))
            # The steps onto a set-back's own record first, each its own change's: another step before it, to about the
            # same time, took the change and was explained by it (the commit security review of 2026-12-22)
            reserved = {}
            for (r1, t1), (r2, t2) in zip(ordered_rt, ordered_rt[1:]):
                mine = made_at.get((path, r2)) if t1 - t2 > UNLOGGED_STEP_NS else None
                if mine is not None and unused(mine, path) == mine and made[mine][1] >= t1 and \
                        abs(made[mine][0] - t2) <= UNLOGGED_STEP_NS:
                    reserved[r2] = (by_record.get((path, r2)) or made[mine][2], made[mine][1], made[mine][0])
                    following[path][mine] = mine + 1
            for i, ((r1, t1), (r2, t2)) in enumerate(zip(ordered_rt, ordered_rt[1:]), 1):
                if t1 - t2 <= UNLOGGED_STEP_NS:
                    continue
                # a logged set-back explains a step only when it fits both ends: its new time within two minutes of
                # the later record's, and the clock it set back from no earlier than the earlier record (the commit
                # security review of 3927c8b6: the new time alone matched, so a crafted change hid a real step)
                # ... and the change's jump matches the records' step (within two minutes): its new time near the
                # later record's and its old one, so, near the earlier's (the review of ace078ff: an old time merely
                # no earlier than the first record's let a jump of any size explain the step)
                # The step's later record is itself a set-back in this log, to about its time and from no earlier
                # than the record before: the change, whatever its size, as the log was quiet up to it (2026-12-22:
                # on the 2012 USB scenario's virtual machine 4616s after quiet minutes read as steps no change logged)
                explained = reserved.get(r2)
                at, looked = unused(bisect.bisect_left(made_new, t2 - UNLOGGED_STEP_NS), path), 0
                while explained is None and at < len(made_new) and made_new[at] <= t2 + UNLOGGED_STEP_NS:
                    if looked >= _ops.MAX_STEP_CANDIDATES:
                        capped_candidates += 1
                        break
                    looked += 1
                    new_at, old, change, own = made[at]
                    if own.get(path):             # named by this log's own record of it
                        change = by_record.get((path, own[path][0])) or change
                    if abs((old - new_at) - (t1 - t2)) <= UNLOGGED_STEP_NS and at_step(at, path, r1, r2):
                        following[path][at] = at + 1
                        explained = (change, old, new_at)
                        break
                    at = unused(at + 1, path)
                late = _written_late(ordered_rt, i, service_starts, kernel_starts) if explained is None else None
                first_boot = late is not None and not late[2]
                first_boots += first_boot
                if late and not first_boot:
                    written_late += 1
                    if listed[None] >= _ops.MAX_UNLOGGED_STEPS:
                        unlisted[None] += 1
                        continue
                    listed[None] += 1
                    steps.append(({**dict.fromkeys(CLOCK_COLUMNS), "old_time": _ns_text(t1), "new_time": _ns_text(t2),
                                   "jump_seconds": round((t2 - t1) / 1e9, 3), "large": False, "source": WRITTEN_LATE,
                                   "basis": _ops.BY_LATE,
                                   "reason": (f"record {r1} is stamped {_ns_text(t1)} and the next, {r2}, "
                                              f"{_ns_text(t2)}: records from before the boot, written once the event "
                                              f"log service had started, then the boot's own start (record {late[0]}, "
                                              f"{_ns_text(late[1])}), stamped just before the service's: the order "
                                              f"every start writes in, and no sign the clock moved (an inference "
                                              f"from records that can be altered, as any can)"), "log": path}, t1, t2))
                    continue
                unlogged += explained is None      # every unexplained step counted, listed or not
                resets.setdefault(path, []).append((r2, t2))        # whichever log explains it
                # one the other log's change explains has that change's place, which can be in an earlier session
                if explained is None or explained[0]["log"] != path:
                    unplaced.append((path, r2, "a step back in its records " + (
                        "no change explains" if explained is None else
                        f"as {explained[0]['source']} (record {explained[0]['record']}) set it"),
                        (explained[0]["log"], explained[0]["record"]) if explained else None))
                kind = explained is not None
                if listed[kind] >= _ops.MAX_UNLOGGED_STEPS:
                    unlisted[kind] += 1
                    continue
                listed[kind] += 1
                if explained is not None:
                    explained = explained[0]
                boot = boot_at(path, r2, t2) is not None
                slow = slow_start(path, r2, t1, t2) if boot else None
                steps.append(({"logged": None, "old_time": _ns_text(t1), "new_time": _ns_text(t2),
                                 "jump_seconds": round((t2 - t1) / 1e9, 3), "large": True, "wrong_since": None,
                                 "logged_again": None, "already_past_old": None, "slow_since": None,
                                 "stamped_early": None, "past_old_by": None, "events_in_window": None,
                                 "also_in": None,
                                 "basis": _ops.BY_ORDER if explained or not first_boot else _ops.BY_FIRST_BOOT,
                                 "explained_by": explained["source"] if explained else None,
                                 "explained_record": explained["record"] if explained else None,
                                 "explained_log": explained["log"] if explained else None,
                                 "source": ("the log's own records step back, as a logged change set back: "
                                            f"{explained['source']} (record {explained['record']})") if explained
                                 else BEFORE_FIRST_BOOT if first_boot else
                                 "no change logged: the log's own records step back",
                                 "reason": (f"record {r1} is stamped {_ns_text(t1)} and the next, {r2}, "
                                            f"{_ns_text(t2)}" + (
                                                ": the log begins at this boot, so nothing shows whether these are an "
                                                "earlier session's records written late (as at every other boot; the "
                                                "installed image's own, where they are from before the installation) "
                                                "or the clock was set back" if first_boot else
                                                f": at a boot, consistent with the session it starts beginning slow: "
                                                f"its clock was set forward {slow[1]} s at "
                                                f"{slow[0]['logged'] or 'its correction'} by {slow[0]['source']} "
                                                f"(record {slow[0]['record']}, the same log, before its next boot), "
                                                f"so this step reads as that slow start, the machine off about "
                                                f"{slow[2]} s between them, rather than the session before running "
                                                f"fast (the logged records it rests on can be altered, as any can)"
                                                if slow else
                                                ": at a boot, so the session before it ran fast and was set right as "
                                                "it started, or the one it starts began slow (its hardware clock "
                                                "behind) and no correction was logged: which is not known (a "
                                                "virtual machine's time sync does either)" if boot else
                                                ": set back with no change logged") + "; an inference "
                                            "from the order the log wrote its records"),
                                 "process": None, "user": None, "log": path, "record": None,
                                 # the clock the step started, until the correction that set it right: clock_windows
                                 "_slow_until": slow[0]["old_time"] if slow else None,
                                 "_slow_by": slow[1] if slow else None}, t1, t2))
            for kind, n in unlisted.items():
                if n:
                    problems.append(f"{cli._printable(path)}: {n} more step(s) back "
                                    + ("that are records written late at a boot" if kind is None else
                                       "that a logged set-back explains" if kind else "with no change logged")
                                    + f" not listed (at most {_ops.MAX_UNLOGGED_STEPS} of each kind a log; "
                                      f"summary.unlogged_steps counts every one unexplained)")
        result.summary["unlogged_steps"] = unlogged
        result.summary["steps_written_late"] = written_late
        if written_late:
            result.notes.append(f"{written_late} step(s) back at a boot are the event log service writing the session "
                                f"before's last records after its own start (source \"{WRITTEN_LATE}\"): no clock "
                                f"change read from them, and no sign the session before ran fast")
        if capped_candidates:
            problems.append(f"{capped_candidates} step(s) back had more than {_ops.MAX_STEP_CANDIDATES} logged set-backs to "
                            f"about their time: the rest were not looked at, and such a step is counted unexplained")
        if first_boots:
            result.notes.append(f"{first_boots} step(s) back at a log's first boot, to records stamped before it: whether "
                                f"written late or by a clock set back is not known (source \"{BEFORE_FIRST_BOOT}\")")
        if unlogged > first_boots:
            result.notes.append(f"{unlogged - first_boots} step(s) back in a log's own record order that no logged change "
                                f"explains (source \"no change logged: ...\"): the clock was set back with no change "
                                f"logged; at a boot, the session before most likely ran fast. Each is an inference "
                                f"from record order")
        # A record with no record number or no time (a crafted or damaged one) takes no part in any order below: it
        # was sorted and compared, and aborted the analysis (the adversarial review of 2026-11-12)
        events = [e for e in events if e[0] is not None]
        events.sort(key=lambda e: e[0])
        times = [e[0] for e in events]
        boots = [at for at, what, *_ in events if what in STARTS]
        if boots:
            result.summary["last_boot"] = _ns_text(max(boots))     # the latest by its clock, which a fast one can skew
        boot_records: dict = {}          # log path: [(record number, UTC ns)] of its boots, in record order
        for at, what, _, path, record in events:
            if what in STARTS and record is not None:
                boot_records.setdefault(path, []).append((record, at))
        for found_boots in boot_records.values():
            found_boots.sort()
        ordered = {path: sorted((record, at) for record, at in found if record is not None and at is not None)
                   for path, found in written.items()}             # each log's records, in record order
        numbers = {path: [record for record, _ in found] for path, found in ordered.items()}
        # each log's large changes, in record order: the stretch between two of them is one clock
        large_records: dict = {}
        for change, old, new in changes:
            if change["large"] and change["record"] is not None:
                large_records.setdefault(change["log"], []).append(change["record"])
        for found_records in large_records.values():
            found_records.sort()
        # When a clock a large change set back had gone fast: the last boot logged before the change (set wrong at
        # boot from the hardware clock), or the last large change before it, whichever is later. A clock set forward
        # is most often one that stopped while the machine slept or a VM was paused, which nothing logs: its start
        # is not inferred. logged_again: the records the same log wrote after the change with times in that stretch
        # (the clock ran it again while they were written; 0: it did not, as far as the log was kept)
        corrected_to = sorted(new for change, old, new in changes if change["large"] and new is not None)
        again: dict = {}                # log path: [(index of the first record after the change, start, end, change)]
        # each log's large set-backs by new time, with the furthest old time reached among those up to each: for
        # past_old_by, looked up by bisection (a scan of every change for each forward jump was quadratic)
        set_backs: dict = {}
        for path in {c["log"] for c, *_ in changes}:
            backs = sorted(((n, o, c) for c, o, n in changes if c["log"] == path and c["large"] and o is not None
                            and n is not None and n < o), key=lambda b: b[0])
            reach, best = [], None
            for n, o, c in backs:
                if best is None or o > best[0]:
                    best = (o, c)
                reach.append(best)
            if backs:
                set_backs[path] = ([n for n, _, _ in backs], reach)
        # each log's large changes by record number, with the time each set the clock to
        set_to: dict = {}
        for c, o, n in changes:
            if c["large"] and c["record"] is not None and n is not None:
                set_to.setdefault(c["log"], []).append((c["record"], n))
        back: dict = {}                 # log path: the set-backs with a record number, in the order of `changes`
        for i, (change, old, new) in enumerate(changes):
            if change["large"] and old is not None and new is not None and new < old and change["record"] is not None:
                back.setdefault(change["log"], []).append(i)
        # before the change in its own log's record order where that log has boots or large changes: a reboot just
        # after a fast clock was set back has a real time below old, and by time alone it was taken for one before the
        # change (the engineering review's D-402). A log with neither (another log's numbers are not comparable) keeps
        # the time-only rule: every time counts, as if at record 0 of a log asked about at record 1
        since: dict = {}                # index in `changes`: the times found, from the boots and from the changes
        all_boots, all_sets = [(0, at) for at in boots], [(0, at) for at in corrected_to]
        for path, asked_at in back.items():
            for own, every, own_aside in ((boot_records.get(path), all_boots, False),
                                          (set_to.get(path), all_sets, True)):
                asked = [(changes[i][0]["record"] if own is not None else 1, changes[i][1],
                          changes[i][2] if own_aside else None) for i in asked_at]
                for i, at in zip(asked_at, _latest_before(every if own is None else own, asked)):
                    if at is not None:
                        since.setdefault(i, []).append(at)
        for i, (change, old, new) in enumerate(changes):
            if i in since:
                start_at = max(since[i])
                change["wrong_since"] = _ns_text(start_at)
                first = bisect.bisect_right(numbers.get(change["log"], ()), change["record"])
                again.setdefault(change["log"], []).append((first, start_at, old, change))
        # logged_again, counted exactly for every set-back: the records after each change (by record number) with
        # times in its stretch, read once per log from its end with a count of the times inserted so far
        # (_count_after). A scan from each change to the log's end was quadratic, and the budget that bounded it
        # ran out after about 25 set-backs on a 200,000-record log, so `--clock-corrected` corrected nothing (the
        # adversarial review of 2026-11-12, reproduced 2026-11-20)
        for path, asked in again.items():
            for (_first, _start, _old, change), count in zip(asked, _count_after(ordered.get(path, ()), asked)):
                change["logged_again"] = count
        # A clock set forward over times the same log had already written, on records before the change: the clock
        # had been set back with no change logged, most often at boot from a hardware clock kept in another zone
        # (local time read as UTC, or the reverse), and this change set it right (the MCP server's round r1110, item
        # 10: on the Windows 10 desktop, a jump from 19:58 to 00:58 after records of 00:17 and 00:46). Only the
        # records since the log's last large change before this one are looked at: before it the clock was another
        # (a fast clock a logged change set back leaves such records too, and they say nothing of this one). The
        # boot after those records and before the change is when it went slow (slow_since), and the records
        # written from it to the change with times up to the old time are stamped about jump_seconds early. Each
        # stretch between two large changes is read once, so the whole is linear in the log
        for change, old, new in changes:
            if not (change["large"] and old is not None and new is not None and new > old) or \
                    change["record"] is None:
                continue
            mine, mine_numbers = ordered.get(change["log"], ()), numbers.get(change["log"], ())
            before = large_records.get(change["log"], ())
            at_change = bisect.bisect_left(before, change["record"])
            last_change = before[at_change - 1] if at_change else -1
            lo, hi = bisect.bisect_right(mine_numbers, last_change), bisect.bisect_left(mine_numbers, change["record"])
            stretch = mine[lo:hi]
            past = [record for record, at in stretch if at > old]
            change["already_past_old"] = len(past)
            if not past:
                continue
            # A large set-back logged in another log only (System's own record of it rolled over, or never written)
            # that reached past these records and came back to before this jump's old time: a fast clock it set
            # right can have written them, so no slow clock is inferred (the review of the repairs, 2026-11-12,
            # reproduced 2026-11-20). The stretch above is bounded by this log's own changes only, as record numbers
            # do not order two logs
            earliest = min(at for _, at in stretch if at > old)
            other = None
            for path, (news, reach) in set_backs.items():
                if path != change["log"]:
                    k = bisect.bisect_right(news, old)     # the set-backs whose new time is at or before old
                    if k and reach[k - 1][0] >= earliest:
                        other = reach[k - 1][1]
                        break
            if other is not None:
                change["past_old_by"] = (f"{other['log'].rsplit('/', 1)[-1]} record {other['record']}: a clock set "
                                         f"back from {other['old_time']} to {other['new_time']}, which the records "
                                         f"past old_time can have been written before")
                continue
            # the boot that came after the last of those records: the slow session's start
            own_boots = boot_records.get(change["log"], [])
            after = None
            for j in range(bisect.bisect_right(own_boots, (past[-1], float("inf"))), len(own_boots)):
                if own_boots[j][0] >= change["record"]:
                    break
                if own_boots[j][1] <= old:
                    after = own_boots[j]
                    break
            if after:
                record, at = after
                change["slow_since"] = _ns_text(at)
                change["stamped_early"] = sum(1 for r, when in stretch if r >= record and when <= old)
        # One change logged by both logs (Kernel-General 1 and Security 4616, within a second or two of each other):
        # one row, the other record named in also_in and its process and account taken in (the MCP server's round
        # r1212: the Data Leakage PC's change read as two)
        merged = set()
        twin_of: dict = {}      # the pair by index, both ways: not by also_in's text, which two records can share
        # (old, new) in CLOCK_SAME_NS steps -> log -> its indices in order, with a pointer past those used or passed:
        # each candidate looked at once (a log of thousands of changes stays linear: the review of 2026-11-12)
        buckets: dict = {}
        for i, (change, old, new) in enumerate(changes):
            if old is not None and new is not None:
                buckets.setdefault((old // CLOCK_SAME_NS, new // CLOCK_SAME_NS), {}).setdefault(
                    change["log"], [[], 0])[0].append(i)
        for i, (change, old, new) in enumerate(changes):
            if i in merged or old is None or new is None:
                continue
            found_j = None
            for bo in (-1, 0, 1):
                for bn in (-1, 0, 1):
                    for path, held in buckets.get((old // CLOCK_SAME_NS + bo, new // CLOCK_SAME_NS + bn), {}).items():
                        if path == change["log"]:
                            continue
                        indices = held[0]
                        while held[1] < len(indices) and (indices[held[1]] <= i or indices[held[1]] in merged):
                            held[1] += 1
                        if held[1] < len(indices):
                            j = indices[held[1]]
                            other, o2, n2 = changes[j]
                            if abs(o2 - old) <= CLOCK_SAME_NS and abs(n2 - new) <= CLOCK_SAME_NS and (
                                    found_j is None or j < found_j):
                                found_j = j
            if found_j is not None:
                # Both rows kept, each naming the other: a log's records can be written by anyone who controls the
                # machine, so neither is dropped, and neither's process or account is taken for the other's (the
                # commit security review of 1b7f1faa: a crafted 4616 timed to match a real change hid its fields)
                other = changes[found_j][0]
                merged.add(found_j)
                twin_of[i], twin_of[found_j] = found_j, i
                change["also_in"] = f"{other['source']} (record {other['record']})"
                other["also_in"] = f"{change['source']} (record {change['record']})"
        result.summary["changes_distinct"] = len(changes) - len(merged)
        for i, (change, _, new) in enumerate(changes):
            placed = change["record"] is not None and new is not None
            unknown = change["jump_seconds"] is None         # by how much not read: it can be a large one
            if (change["large"] or unknown) and placed:
                resets.setdefault(change["log"], []).append((change["record"], new))
            if change["large"] or unknown:
                twin = changes[twin_of[i]][0] if i in twin_of else None
                unplaced.append((change["log"], change["record"] if placed else None,
                                 f"{change['source']} (record {change['record']})",
                                 (twin["log"], twin["record"]) if twin is not None and twin["large"] else None))
        last = _last_session(starts_seen, stops_seen, resets, unplaced)
        if last:
            result.summary["last_session"] = {**last, "logs_not_read_whole": unread}
        result.summary["logs_not_read_whole"] = unread
        # Each large change's window: from it to the next large change, the times written on the clock it set,
        # moved by jump_seconds from the clock before it: which times a change touched, in wall-clock terms (the MCP
        # server's round r1212: which of my times are shifted, and by how much)
        bigs = sorted(((old, new, c) for k, (c, old, new) in enumerate(changes)
                       if k not in merged and c["large"] and old is not None and new is not None),   # a change once
                      key=lambda t: (t[2]["logged"] or "", t[2]["record"] or 0))
        windows = []
        for k, (old, new, c) in enumerate(bigs):
            until = bigs[k + 1][0] if k + 1 < len(bigs) else None
            windows.append({"from": _ns_text(new), "until": _ns_text(until) if until is not None else None,
                            "clock_moved_seconds": round((new - old) / 1e9), "change_logged": c["logged"],
                            "change": f"{c['source']} (record {c['record']})"})
        result.summary["affected_windows"] = windows
        # what each clock a change set went on to, for a time after it: a session table that said "then corrected"
        # and a check of a time that said "not known" were one output's (the MCP server's rounds)
        known: dict = {}
        for path, found_records in ordered.items():
            if path in unread or not marked.get(path):      # a boot not read, or none: where a stretch ends is not known
                continue
            stretches, said = _clock_runs(found_records, numbers[path], [m for m in marked[path] if m[1] is not None], [
                (c["record"], old, new, c) for c, old, new in changes
                if c["log"] == path and c["large"] and c["record"] is not None])
            for stretch in stretches:
                stretch["change"]["_set"] = {**stretch, "change": None}
            for at, (floor, last) in said.items():
                known.setdefault(at, []).append((path, floor, last))
        sessions = _clock_sessions(sorted(set(boots)), bigs, known, marked)
        if sessions:
            result.summary["sessions"] = sessions
            estimated = sum(1 for s in sessions if s.get("estimate"))
            result.notes.insert(0, f"{len(sessions)} session(s) from one boot to the next (summary.sessions), in the "
                                   f"order the logs' records have them, not by time: `until` is the next boot by its "
                                   f"own clock, and can read earlier than `boot`. The plain reading: each with the corrections logged in it and the offset at its boot "
                                   f"(how far the clock ran from the real time until corrected); a session with none "
                                   f"logged has its offset not known"
                                   + (f", {estimated} with the other sessions' offset offered as an estimate"
                                      if estimated else "")
                                   + ". The verdicts below give each stretch's detail")
            # the table first: one line a session, before the prose (the MCP server's round r1221)
            table = "; ".join(f"{n}) {s['boot']} to {s['until'] or 'the log end'}"
                              + (f" (the next boot in the log, though its clock read {s['until_earlier_seconds']} s earlier)"
                                 if "until_earlier_seconds" in s else "") + f": {s['verdict']}"
                              for n, s in enumerate(sessions, 1))
            result.notes.insert(0, f"per session, one verdict each (summary.sessions[].verdict): {table}")
        # the steps back no change logged, on their own: an inference, never another window's end (the commit security
        # review of 1f082e16), by the time the clock was set back to
        result.summary["inferred_windows"] = [
            {"from": c["new_time"], "clock_moved_seconds": round((new - old) / 1e9), "log": c["log"],
             "change": c["source"],
             "explained_by": None if c["source"].startswith("no change logged") else c["source"]}
            for c, old, new in sorted(steps, key=lambda t: t[2]) if c["source"] not in (WRITTEN_LATE, BEFORE_FIRST_BOOT)]
        # A short verdict per stretch, in the words a report needs (the MCP server's rounds r1215 and r1216: still
        # asked, after both rounds turned wrong_since, slow_since and already_past_old into it by hand)
        verdicts = []
        # The same stretches in fields, with a verdict of a few words (the MCP server's round r1229: the sentences,
        # each complete, were too long to be read to their end)
        stretches = []

        def stretch(start, end, seconds: int, basis: str, short: str, again=None):
            stretches.append({"from": start, "until": end, "clock_off_seconds": seconds, "basis": basis,
                              "logged_again": again, "verdict": short})

        # One verdict for one change logged by both logs (System's Kernel-General 1 and Security's 4616; the MCP
        # server's round r1217: two verdicts for one stretch). Built from whichever record of the pair dates the
        # wrong clock (each from its own log's boot): a pair whose kept record has no start but whose twin has one
        # still gets its verdict (the commit security review of dbb10424), naming both records, and the other's
        # start where both have one and they differ. The twins found by a table, once (a scan per change was
        # quadratic in the changes)
        # The pair by index (twin_of), never by also_in's text: two records can print alike (the commit security
        # review of 364537c5). A pair is large if either record is, the verdict built from a large one: a twin that
        # alone is large is not skipped with its partner
        for k, (c, old, new) in enumerate(changes):
            if old is None or new is None or k in merged:
                continue
            twin = changes[twin_of[k]][0] if k in twin_of else None
            if not (c["large"] or (twin is not None and twin["large"])):
                continue
            dated = "wrong_since" if new < old else "slow_since"
            candidates = [r for r in (c, twin) if r is not None and r["large"]]
            basis = next((r for r in candidates if r.get(dated)), candidates[0])
            other = twin if basis is c else c
            by = (f"{c['source']}, record {c['record']}" + (f"; also {c['also_in']}" if c.get("also_in") else ""))
            if other is not None and other.get(dated) and other[dated] != basis.get(dated):
                by += f"; by {other['source']}, from {other[dated]}"
            if basis.get("wrong_since") and new < old:
                again = basis.get("logged_again")
                verdicts.append(
                    f"times between {basis['wrong_since']} and {c['old_time']} were written on a clock "
                    f"{round((old - new) / 1e9)} s fast (set back by {by}): each reads that much later "
                    f"than the real time" + ("" if again == 0 else
                                    f"; except from {_ns_text(max(cli._when(basis['wrong_since']), new))} to "
                                    f"{c['old_time']}, which the clock ran again after the change"
                                    + (f" ({again} record(s) logged then)" if again else "")
                                    + ": a time there may be either"))
                stretch(basis["wrong_since"], c["old_time"], round((old - new) / 1e9), _ops.BY_LOG,
                        f"{round((old - new) / 1e9)} s fast; set back by a logged change"
                        + ("" if again == 0 else "; part of it ran twice"), again)
            elif basis.get("slow_since") and new > old:
                verdicts.append(f"times between {basis['slow_since']} and {c['old_time']} were written on a clock "
                                f"{round((new - old) / 1e9)} s slow (set forward by {by}): each reads that much "
                                f"earlier than the real time")
                stretch(basis["slow_since"], c["old_time"], -round((new - old) / 1e9), _ops.BY_LOG,
                        f"{round((new - old) / 1e9)} s slow; set forward by a logged change")
        # A step with a logged change seconds away (the MCP server's round r1217: steps at a boot read as jumps, a
        # second verdict for one stretch): its high side moments before a logged set-back (the clock that change
        # corrected), or its low side moments before a logged set-forward (a clock that came up slow at the boot).
        # Said beside the step's verdict, which stays, as the step stays listed and counted: one end of a step near a
        # change is a reading, not the both-ends fit that explains one above, and a crafted change must not hide one
        logged = sorted(((old, new, c) for k, (c, old, new) in enumerate(changes)
                         if k not in merged and c["large"] and c["logged"] and old is not None and new is not None),
                        key=lambda t: (t[0], t[1]))
        logged_old = [t[0] for t in logged]

        def beside(t: int, back: bool):
            at = bisect.bisect_left(logged_old, t)
            for old, new, c in logged[at:at + 8]:
                if old - t > STEP_BESIDE_NS:
                    break
                if (new < old) == back:
                    return old, new, c
            return None

        for c, old, new in sorted(steps, key=lambda t: t[2]):
            if c["source"].startswith("no change logged"):
                line = (f"times between {c['new_time']} and {c['old_time']} may have been written on a "
                        f"clock {round((old - new) / 1e9)} s fast: {c['log']}'s records step back there with "
                        f"no change logged (an inference from record order; when that clock began is not "
                        f"known, and the session before may have run fast throughout)")
                fast = beside(old, True)
                slow = beside(new, False) if fast is None else None
                if fast:
                    o, n, change = fast
                    line += (f"; but its high side is {round((o - old) / 1e9, 1)} s before {change['source']} "
                             f"(record {change['record']}) set the clock back {round((o - n) / 1e9)} s: most likely "
                             f"that clock, fast for moments, and the records at the boot written out of order, not a "
                             f"session that ran {round((old - new) / 1e9)} s fast (that change's own verdict covers it)")
                elif slow:
                    o, n, change = slow
                    line += (f"; but its low side is {round((o - new) / 1e9, 1)} s before {change['source']} "
                             f"(record {change['record']}) set the clock forward {round((n - o) / 1e9)} s: most "
                             f"likely the clock came up slow at the boot, times from {c['new_time']} to "
                             f"{_ns_text(o)} reading about that much early, and the session before ran right")
                verdicts.append(line)
                off = round((old - new) / 1e9)
                stretch(c["new_time"], c["old_time"], off, _ops.BY_ORDER,
                        f"perhaps {off} s fast; no change logged" if not (fast or slow) else
                        f"most likely not {off} s fast: a logged change seconds away explains one end")
        if verdicts:
            result.summary["verdicts"] = verdicts[:_ops.MAX_UNLOGGED_STEPS * 2]
            result.summary["stretches"] = stretches[:_ops.MAX_UNLOGGED_STEPS * 2]
            result.notes.append(f"{len(verdicts)} stretch(es) with a verdict (summary.verdicts; in fields, with a few words each, "
                                f"summary.stretches): which times were written on a clock how far off, in a line each"
                                + (f"; the first {_ops.MAX_UNLOGGED_STEPS * 2} given" if len(verdicts) >
                                   _ops.MAX_UNLOGGED_STEPS * 2 else ""))
        if windows:
            result.notes.append(f"{len(windows)} window(s) of times written on a clock a large change set "
                                f"(summary.affected_windows): from each change's new time to the next large change's "
                                f"old time, the clock read clock_moved_seconds from the one before it: how far that "
                                f"change moved the clock, not how wrong the times in the window are (each session's "
                                f"verdict says that, as far as it is known). A time recorded in a window was written on "
                                f"that clock, which of the two was right being another question (wrong_since, "
                                f"already_past_old)")
        if merged:
            result.notes.append(f"{len(merged)} change(s) logged by both logs (old and new times within "
                                f"{CLOCK_SAME_NS // 1_000_000_000} s): both rows kept, each naming the other in also_in "
                                f"(summary.changes_distinct counts them once); compare their process and account")
        # a logon's second record is listed as one, and not counted as a logon more: how many are among the first N
        seconds = [0, *itertools.accumulate(e[1] == SECOND_RECORD for e in events)]
        spans: list = []                # (first, last) index ranges of events in some window, to count each once
        for change, old, new in changes:
            if change["large"] and old is not None and new is not None:
                start = bisect.bisect_left(times, min(old, new))      # the window found by bisection: no scan
                end = bisect.bisect_right(times, max(old, new))
                if end > start:
                    spans.append((start, end))
                    shown = "; ".join(f"{what} ({event_id}) at {_ns_text(at)}" for at, what, event_id, *_ in
                                      events[start:min(end, start + MAX_EVENTS_SHOWN)])
                    again_in = seconds[end] - seconds[start]
                    change["events_in_window"] = f"{end - start - again_in}" + (
                        f" (and {again_in} second record(s) of a logon)" if again_in else "") + f": {shown}" + (
                        "; ..." if end - start > MAX_EVENTS_SHOWN else "")
            yield change
        for step_row, _, _ in steps:       # after the logged changes: inferred from record order, said as such
            yield step_row
        flagged = second_records = reach = 0
        for start, end in sorted(spans):  # the union of the windows' index ranges
            if end > reach:
                twice = seconds[end] - seconds[max(start, reach)]
                second_records += twice
                flagged += end - max(start, reach) - twice
                reach = end
        result.summary.update(changes=found, large=large, logs=len(logs), events_in_windows=flagged)
        if capped:
            result.notes.append(f"more than {_ops.MAX_WINDOW_EVENTS} logon, logoff, startup and shutdown events: only the "
                                f"first {_ops.MAX_WINDOW_EVENTS} read are checked against the clock changes' windows")
        if flagged:
            result.notes.append(f"{flagged} logon, logoff, startup or shutdown event(s) were logged with times inside a "
                                f"large jump's window (events_in_window): set back, the clock ran those times twice, so "
                                f"such an event may come from before or after the change; set forward, it never "
                                f"showed them, so the event was logged on the clock before the change, or, where "
                                f"already_past_old counts records, in an earlier session on the right clock"
                                + (f". A logon Windows logged twice, for its two sessions, counts once ({second_records} "
                                   f"second record(s) in these windows, listed as such; evtx's linked_logon)"
                                   if second_records else ""))
        if large:
            result.notes.append("wrong_since, for a clock set back: when it had gone fast, if the change set it right: "
                                "the last boot logged before it, or the last large change before it (an inference). "
                                "logged_again: records the same log wrote after the change with times in that "
                                "stretch; 0 means the clock did not run it again while the log was kept, so, if the change set it right, a time "
                                "in it was written on the fast clock (`timeline --clock-corrected` corrects those). A "
                                "clock set forward had most often stopped (sleep, a paused VM) at a moment nothing "
                                "logs: no wrong_since. already_past_old, for a clock set forward: the records the same "
                                "log wrote before the change, since its last large change, with times after its old "
                                "time; when there are any, the clock had most likely been set back with no change "
                                "logged, most often at boot from a hardware "
                                "clock kept in another zone, and this change set it right: slow_since is then the "
                                "first boot the log wrote after those records and before the change (its time on "
                                "the slow clock; empty when there is none), and stamped_early counts the records "
                                "from that boot to the change with times up to old_time, each stamped about "
                                "jump_seconds early, while the records counted in already_past_old are on the "
                                "right clock. past_old_by names a large set-back logged in another log that reached past "
                                "those records and came back before old_time (System's own record of it rolled over): "
                                "a fast clock it set right can have written them, so no slow_since is inferred. "
                                "Only records since the log's last large change before this one are "
                                "looked at: before it the clock was another one (an inference; `timeline "
                                "--clock-corrected` does not correct these, as the earlier session can have "
                                "written the same times rightly). logged_again is counted for every clock set back that "
                                "has a wrong_since")
        result.notes.append(f"{found} clock change(s), {large} of more than {CLOCK_JUMP} s; times are UTC; "
                            f"jump_seconds is new minus old: a guest clock set wrong at boot, or by hand, jumps by "
                            f"hours; Windows Time's corrections are seconds")
        other = None if opts is None else norows.elsewhere(session, None, "System and Security event logs", CLOCK_LOGS, (row["path"] for row in logs), ends=CLOCK_LOG_NAMES,
                                                           then="`evtx` reads them where a path is given")
        if other:
            result.summary["elsewhere"] = len(other[0])
            result.notes.append(other[1])
        result.notes.extend(problems)

    result = _simple_result("clock-changes", CLOCK_COLUMNS, rows)
    # an analysis asked for (the internal readers pass no options), of a virtual disk inside another image
    guest = opts is not None and str(getattr(session, "source", None) or "").startswith("inner:")
    if asked or guest:
        read = result.rows

        def then_checked():
            kept = list(read)
            # before the last row is given, so that a reader of the rows alone has them too
            done = Result("clock-changes", [], kept, {}, result.summary)
            try:
                clock = _ops.guest_clock_session(session, log, done) if guest else None
            except (Exception, SystemExit) as exc:      # the rows are read: kept, whatever this meets
                clock = None
                result.notes.append(f"guest clock: not read: {cli._printable(failed_because(exc))}")
            if clock:
                # what `system` gives as guest_clock, beside the session it stands for (the MCP server's round r1224:
                # the two were given apart, and read as contradicting each other)
                result.summary["guest_clock"] = {k: v for k, v in clock.items() if not k.startswith("_")}
                result.notes.insert(0, f"guest clock: {clock['offset_seconds']:+d} s against the host at the last "
                                       f"shutdown, {clock['guest_shutdown']} (system's guest_clock): " + (
                                           f"it stands for no session's times: {clock['not_offered']}"
                                           if clock["not_offered"] else
                                           f"for times from {clock['from']} to then only; a session before can have "
                                           f"another offset: see summary.sessions"))
            if not asked:
                yield from kept
                return
            try:
                checked = _ops.check_times(session, asked, done, log)
            except (Exception, SystemExit) as exc:      # the rows are read: kept, whatever the check meets
                why = cli._printable(failed_because(exc))
                checked = [{"time": given, "utc": _ns_text(at), "verdict": "not_checked", "corrected": None,
                            "estimated": None, "note": f"the check failed: {why}"} for given, at in asked]
            result.summary["checked_times"] = checked
            result.notes[:0] = [f"checked: {cli._printable(c['time'])}: {c['verdict']}"
                                + (f", {c['corrected']}" if c["corrected"] else "")
                                + (f", {c['estimated']} by an estimate" if c["estimated"] else "") + f" ({c['note']})"
                                for c in checked]
            yield from kept
        result.rows = then_checked()
    return result
