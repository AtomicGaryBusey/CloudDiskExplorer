"""The time zone a system was set to, read from the evidence itself, with the artifact it came from.

Timestamps in logs, documents and many file formats are local time; to put them on one clock, an examiner needs the
zone the system used. Each finding names its source (a registry key and its last-write time, a symlink, a file), so
it can be checked and cited.

- Windows: the SYSTEM hive (transaction logs replayed, see registry.py), `Select\\Current` to the control set in
  use, then `Control\\TimeZoneInformation`: the zone's key name (Vista and later) or standard name, its bias, the
  daylight-saving rules, and ActiveTimeBias, the offset in effect when Windows last wrote the key.
- Linux and macOS: /etc/localtime (a symlink into a zoneinfo folder names the zone; a copied file still ends with a
  POSIX TZ rule in TZif version 2 and later) and /etc/timezone (Debian and Ubuntu).
- iOS: /private/var/db/timezone/localtime (a symlink, as on macOS; on the data volume alone, /db/timezone/localtime)
  and the Settings app's com.apple.preferences.datetime.plist (the city shown, and whether a zone was chosen).
- Android: the persist.sys.timezone system property (a file of its own under /data/property before Android 9, one
  protobuf file, persistent_properties, since), with auto_time_zone and auto_time from the settings provider
  (settings.db before Android 7, with its write-ahead log applied in memory (sqlitewal.py);
  /data/system/users/0/settings_global.xml since; Android 12's binary XML is not read yet). A property's write time is the device's clock then: a phone set up before its clock was set writes
  dates in 1970 or 2000.

A named zone (Unix, iOS, Android) also gets its UTC offsets, from the tz database installed on this computer, for the
year the artifact was written (rules change: a zone's offsets in 2012 are not always today's).
"""

from __future__ import annotations

import re
import struct
from datetime import datetime, timezone as _utc_tz

from . import bounded
from . import abx, files, registry

MAX_HIVE_READ = 512 << 20          # a SYSTEM hive is tens of MB; never read more than this into memory
MAX_SMALL_FILE = 1 << 20           # /etc/localtime, /etc/timezone
WEEKS = {1: "first", 2: "second", 3: "third", 4: "fourth", 5: "last"}
DAYS = ("Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday")
MONTHS = ("", "January", "February", "March", "April", "May", "June", "July", "August", "September", "October",
          "November", "December")


class TimezoneError(Exception):
    pass


def utc_offset(minutes: int) -> str:
    """Minutes east of UTC as "UTC+05:30" / "UTC-06:00" / "UTC"."""
    if minutes == 0:
        return "UTC"
    sign = "+" if minutes > 0 else "-"
    return f"UTC{sign}{abs(minutes) // 60:02}:{abs(minutes) % 60:02}"


def _signed(value) -> int:
    return value - (1 << 32) if isinstance(value, int) and value >= 1 << 31 else value


def transition_fields(data: bytes, layout: str = "time_fields") -> dict | None:
    """A transition date as fields ({year, month, day, weekday, hour, minute}; day is the week of the month, 5 the last,
    when year is 0), or None when there is no rule or it is invalid: what zoneofrecord.py applies."""
    if not isinstance(data, (bytes, bytearray)) or len(data) < 16:
        return None
    if layout == "systemtime":
        year, month, dow, day, hour, minute, _second, _ms = struct.unpack_from("<8H", data)
    else:
        year, month, day, hour, minute, _second, _ms, dow = struct.unpack_from("<8H", data)
    if not 1 <= month <= 12 or hour > 23 or minute > 59 or (year == 0 and (day not in WEEKS or dow > 6)):
        return None
    return {"year": year, "month": month, "day": day, "weekday": dow, "hour": hour, "minute": minute}


def transition_rule(data: bytes, layout: str = "time_fields") -> str | None:
    """A daylight-saving transition date: "the last Sunday of October at 02:00", a fixed date, or None (no rule).

    TimeZoneInformation's DaylightStart and StandardStart hold the kernel's TIME_FIELDS (Year, Month, Day, Hour,
    Minute, Second, Milliseconds, Weekday: the weekday last), not a SYSTEMTIME (Year, Month, DayOfWeek, Day, Hour,
    ...) as the TZI value under "Time Zones" in the SOFTWARE hive does. With a year of 0 the date recurs: Day is
    the week of the month (5 = the last) and the weekday counts from Sunday."""
    if not isinstance(data, (bytes, bytearray)) or len(data) < 16:
        return None
    if layout == "systemtime":
        year, month, dow, day, hour, minute, _second, _ms = struct.unpack_from("<8H", data)
    else:
        year, month, day, hour, minute, _second, _ms, dow = struct.unpack_from("<8H", data)
    if month == 0:
        return None
    if not 1 <= month <= 12 or hour > 23 or minute > 59:
        return f"invalid ({bytes(data[:16]).hex()})"
    if year == 0:
        if day not in WEEKS or dow > 6:
            return f"invalid ({bytes(data[:16]).hex()})"
        return f"the {WEEKS[day]} {DAYS[dow]} of {MONTHS[month]} at {hour:02}:{minute:02}"
    return f"{year:04}-{month:02}-{day:02} {hour:02}:{minute:02} (that year only)"


def _lookup(index, path: str):
    """The live index row at `path`, compared ignoring case (Windows paths), or None."""
    rows = [row for row in index.lookup_all(path, case_insensitive=True) if not row["deleted"]]
    return rows[0] if rows else None


def _read(volume, disk, row, limit: int) -> bytes:
    if row["size"] > limit:
        raise TimezoneError(f"{row['path']} is {row['size']} bytes; more than the {limit} read")
    return b"".join(files.stream(volume, disk, row))


MAX_HIVES = 16
# The folders where Windows keeps the hives of the installation on this volume, and of the one an upgrade set aside.
CONFIG_FOLDERS = {"/windows/system32/config": "system", "/winnt/system32/config": "system",
                  "/windows.old/windows/system32/config": "older installation",
                  "/windows.old/winnt/system32/config": "older installation"}


def config_hives(index, name: str) -> tuple[list, bool]:
    """(the live hives called `name` (SYSTEM, SAM, SOFTWARE) on the volume, whether more were left out). The places
    Windows itself uses come first, always; then any other file at .../System32/config/NAME (a collection's
    /C/Windows/..., an archive's members, or a copy a user put anywhere), up to MAX_HIVES in all. Paths are compared
    ignoring case."""
    name = name.lower()
    rows = []
    for folder in CONFIG_FOLDERS:
        found = _lookup(index, f"{folder}/{name}")
        if found is not None and found["kind"] == "file":
            rows.append(found)
    seen = {row["path"] for row in rows}
    others = index.db.execute("SELECT * FROM entries WHERE deleted = 0 AND kind = 'file' AND name = ? COLLATE NOCASE "
                              "AND lower(path) LIKE ? ORDER BY length(path), path", (name, f"%/system32/config/{name}"))
    more = False
    for row in others:
        if row["path"] in seen or not row["path"].lower().endswith(f"/system32/config/{name}"):
            continue
        if len(rows) >= MAX_HIVES:
            more = True
            break
        rows.append(row)
    return rows, more


def system_hives(index) -> tuple[list, bool]:
    return config_hives(index, "system")


def location(path: str) -> str:
    """"system", "older installation" or "elsewhere" (a collection, an archive, or a copy in any folder)."""
    return CONFIG_FOLDERS.get(path.lower().rpartition("/")[0], "elsewhere")


def load_hive(volume, disk, index, row):
    """(dissect.regf hive, registry.Replay, the paths of the logs used) for a hive file and its transaction logs."""
    primary = _read(volume, disk, row, MAX_HIVE_READ)
    log_rows, log_notes = registry.log_entries(index, row, True, MAX_HIVE_READ)     # its own state's (D-711)
    logs = [_read(volume, disk, r, MAX_HIVE_READ) for r in log_rows]
    log_paths = [r["path"] for r in log_rows]
    hive, replayed = registry.open_hive(primary, logs)
    replayed.notes[:0] = log_notes
    for text in [*log_notes, *replayed.warnings]:       # with the hive's own notes too: most analyses give only those
        registry._note(hive.root(), None, f"hive {row['path']}: {text}")
    return hive, replayed, log_paths


def replay_json(replayed) -> dict:
    return {"dirty": replayed.dirty, "format": replayed.format, "applied": replayed.applied, "notes": replayed.notes}


def windows(volume, disk, index, row, history: bool = False) -> dict:
    """The Windows time zone from one SYSTEM hive (`row`, its index entry) and its transaction logs; with `history`,
    also the zones the System log's daily uptime events name (zone_history: a download on a remote disk)."""
    hive_path = row["path"]
    hive, replayed, log_paths = load_hive(volume, disk, index, row)
    finding = {"source": "Windows registry", "artifact": hive_path, "location": location(hive_path), "logs": log_paths,
               "replay": replay_json(replayed), "notes": []}
    try:
        select = registry.values(registry.open_path(hive, "Select", finding["notes"]), finding["notes"])
        current = int(select["Current"])
    except Exception:
        raise TimezoneError(f"{hive_path} has no Select\\Current value: not a SYSTEM hive, or damaged") from None
    key_path = f"ControlSet{current:03}\\Control\\TimeZoneInformation"
    try:
        key = registry.open_path(hive, key_path, finding["notes"])
    except Exception:
        raise TimezoneError(f"{hive_path} has no {key_path} key") from None
    unreadable: list = []
    values = registry.values(key, finding["notes"], unreadable)
    finding["notes"].extend(f"value {name!r} could not be read" for name in unreadable)
    bias = _signed(values.get("Bias"))
    if not isinstance(bias, int):
        raise TimezoneError(f"{key_path} has no Bias value")
    standard_bias = _signed(values.get("StandardBias", 0)) or 0
    daylight_bias = _signed(values.get("DaylightBias", 0)) or 0
    active = _signed(values.get("ActiveTimeBias"))
    daylight_rule = transition_rule(values.get("DaylightStart"))
    standard_rule = transition_rule(values.get("StandardStart"))
    finding.update(
        key=key_path, written=registry.key_written_ns(key), control_set=current,
        name=values.get("TimeZoneKeyName") or values.get("StandardName"),
        standard_name=values.get("StandardName"), daylight_name=values.get("DaylightName"),
        # Windows biases are minutes WEST of UTC (local time + bias = UTC); offsets here are minutes east.
        standard_offset=-(bias + standard_bias),
        daylight_offset=-(bias + daylight_bias) if daylight_rule else None,
        active_offset=-active if isinstance(active, int) else None,
        daylight_starts=daylight_rule, standard_starts=standard_rule,
        # The same rules as fields, to put a time on this machine's clock (zoneofrecord.py)
        rules={"daylight": transition_fields(values.get("DaylightStart")),
               "standard": transition_fields(values.get("StandardStart"))} if daylight_rule else None,
        dynamic_daylight_disabled=bool(values.get("DynamicDaylightTimeDisabled")) if
        "DynamicDaylightTimeDisabled" in values else None,
        real_time_is_universal=bool(values.get("RealTimeIsUniversal")) if "RealTimeIsUniversal" in values else None,
    )
    if isinstance(finding["name"], str) and finding["name"].startswith("@"):
        finding["notes"].append("the zone's names are resource references (@tzres.dll,-N); TimeZoneKeyName is its name")
    key_name = values.get("TimeZoneKeyName")
    if isinstance(key_name, str) and key_name and not finding["dynamic_daylight_disabled"]:
        try:
            finding["dynamic"] = dynamic_rules(volume, disk, index, hive_path, key_name, finding["notes"])
        except Exception as exc:                # never at the cost of the zone itself
            finding["notes"].append(f"the zone's per-year rules (Dynamic DST) not read: {type(exc).__name__}")
    try:
        finding["earlier"] = earlier_values(volume, disk, index, hive_path, key, finding["notes"])
    except Exception as exc:                    # never at the cost of the zone itself
        finding["earlier"] = []
        finding["notes"].append(f"earlier values not looked for: {type(exc).__name__}")
    if history:
        try:
            finding["history"] = zone_history(volume, disk, index, hive_path)
        except Exception as exc:                # never at the cost of the zone itself
            finding["history"] = None
            finding["notes"].append(f"the System log's zone history not read: {type(exc).__name__}")
        for old in finding["earlier"]:
            old["changed"] = _changeover(finding.get("history"), old.get("candidates") or [], old.get("remains"))
    registry.add_lookup_notes(finding["notes"], hive)
    return finding


MAX_HISTORY_EVENTS = 200_000
UPTIME_ZONE = re.compile(r"^(-?\d{1,5}) (.{1,128})$")


def zone_history(volume, disk, index, system_path: str) -> list[dict] | None:
    """The zones the System log's daily uptime events (EventLog 6013) name, in the order they were logged (record
    numbers: the clock that stamped them may have jumped), as runs: [{"zone", "offset" (minutes east), "first",
    "last" (logged, UTC ns), "first_record", "last_record", "events"}], or None when there is no System log."""
    from . import evtx

    windows_dir = system_path.rsplit("/System32/", 1)[0] if "/System32/" in system_path else None
    row = _lookup(index, f"{windows_dir}/System32/winevt/Logs/System.evtx") if windows_dir is not None else None
    if row is None or row["kind"] != "file":
        return None
    data = _read(volume, disk, row, evtx.MAX_EVTX)
    seen = []
    for rec in evtx.read(data, []):
        if rec.event_id != 6013 or (rec.provider or "").lower() != "eventlog" or rec.record is None:
            continue
        values = rec.data.get("Data") if isinstance(rec.data, dict) else None
        text = values[-1] if isinstance(values, list) and values and isinstance(values[-1], str) else ""
        found = UPTIME_ZONE.match(text.strip())
        if not found:
            continue
        when = rec.time_created
        ns = int(when.timestamp()) * 1_000_000_000 + when.microsecond * 1000 if when is not None else None
        seen.append((rec.record, ns, found.group(2), -int(found.group(1))))
        if len(seen) >= MAX_HISTORY_EVENTS:
            break
    runs: list[dict] = []
    for record, ns, zone, offset in sorted(seen):
        if runs and runs[-1]["zone"] == zone and runs[-1]["offset"] == offset:
            runs[-1].update(last=ns, last_record=record, events=runs[-1]["events"] + 1)
        else:
            runs.append({"zone": zone, "offset": offset, "first": ns, "last": ns, "first_record": record,
                         "last_record": record, "events": 1})
    # A run logged later than the next one began, though written before it (record numbers only grow): the clock was
    # set back between them, so its times are not where it falls in time (the cdexp MCP server's round 28: the Data
    # Leakage PC's one Pacific record, stamped by the clock before setup set it back, read as a brief change on 03-25)
    for run, after in zip(runs, runs[1:]):
        if run["last"] is not None and after["first"] is not None and run["last"] > after["first"]:
            run["out_of_order"] = after["first_record"]
    return runs


def _changeover(history, candidates: list, remains) -> dict | None:
    """When an earlier zone gave way, from the zone history: the last uptime event naming one of the zones the
    earlier value may have been (or one ending as its remains do), and the first naming another after it."""
    if not history:
        return None
    names = {z["name"].casefold() for z in candidates if z.get("name")}
    tail = (remains or "").casefold()

    def was(zone: str) -> bool:
        folded = zone.casefold()
        return folded in names or bool(tail) and folded.endswith(tail)
    for i, run in enumerate(history[:-1]):
        if was(run["zone"]) and not was(history[i + 1]["zone"]):
            after = history[i + 1]
            return {"from": run["zone"], "to": after["zone"], "last_seen": run["last"], "last_record": run["last_record"],
                    "first_after": after["first"], "first_record_after": after["first_record"]}
    return None


EARLIER_VALUES = ("TimeZoneKeyName", "StandardName", "DaylightName")
ZONES_KEY = "Microsoft\\Windows NT\\CurrentVersion\\Time Zones"
MAX_ZONES = 1024
MAX_REMAINS = 1024              # characters of an earlier value read from a cell


def remains(value) -> tuple[str, int] | None:
    """(the text left in a string value's data cell past the value, how many characters of that earlier value the
    current one covers), or None. A value rewritten with a shorter one keeps its cell: the earlier value's tail stays
    after the new value's terminator, up to its own (on the Africa DFIR 2021 Windows 10 image, "UTC" over
    "Pacific Standard Time" leaves "fic Standard Time")."""
    cell = getattr(value, "cell", None)
    if cell is None or cell.DataLength & 0x80000000 or getattr(value, "is_big_value", False):
        return None
    try:
        data = value.hive.cell_data(cell.Data)
    except Exception:
        return None
    size = value.size
    if size % 2 or not 0 < size < len(data):
        return None
    chars = []
    for at in range(size, min(len(data) - 1, size + 2 * MAX_REMAINS), 2):   # a zone name is short: never more
        code = data[at] | data[at + 1] << 8
        if code == 0:
            fragment = "".join(chars)
            return (fragment, size // 2) if len(fragment) >= 3 else None
        if not 0x20 <= code < 0xD800:
            return None                         # not text: bytes the cell never held as a name
        chars.append(chr(code))
    return None                                 # no terminator: not a whole earlier value


def _zone_list(volume, disk, index, system_path: str, notes: list | None = None) -> dict | None:
    """{every name a zone is known by (key name, display and MUI names): (key name, standard and daylight offsets)}
    from the same installation's SOFTWARE hive, or None."""
    folder = system_path.rpartition("/")[0]
    row = _lookup(index, f"{folder}/SOFTWARE")
    if row is None or row["kind"] != "file":
        return None
    try:
        hive, _, _ = load_hive(volume, disk, index, row)
        zones = registry.open_path(hive, ZONES_KEY, notes)
    except Exception:
        return None
    found = {}
    for n, key in enumerate(zones.subkeys()):
        if n >= MAX_ZONES:
            break
        try:
            values = registry.values(key, notes)
        except Exception:
            continue
        tzi = values.get("TZI")
        offsets = (None, None)
        if isinstance(tzi, (bytes, bytearray)) and len(tzi) >= 44:
            bias, standard, daylight = (_signed(x) for x in struct.unpack_from("<III", tzi, 0))
            month = struct.unpack_from("<H", tzi, 28 + 2)[0]       # DaylightDate's month: 0 means no daylight time
            offsets = (-(bias + standard), -(bias + daylight) if month else None)
        for alias in (key.name, values.get("Std"), values.get("Dlt"), values.get("MUI_Std"), values.get("MUI_Dlt")):
            if isinstance(alias, str) and alias:
                found.setdefault(alias, (key.name, *offsets))
    return found



def named_zone(volume, disk, index, system_path: str, name: str, zones: dict | None = None) -> dict | None:
    """A Windows zone the installation knows by `name` (a key, display or standard name, as the System log's uptime
    events give it), as a `timezone` finding zoneofrecord.from_finding takes: its offsets and daylight-saving rules from
    the same installation's SOFTWARE hive, its Dynamic DST years too; None where it has no such zone. The uptime events
    give only the standard bias, so a time in summer was put an hour off without the rules (the MCP server's round
    r1218). `zones`: _zone_list's answer, when it was read already."""
    zones = zones if zones is not None else _zone_list(volume, disk, index, system_path)
    if not zones or name not in zones:
        return None
    key_name = zones[name][0]
    row = _lookup(index, f"{system_path.rpartition('/')[0]}/SOFTWARE")
    try:
        hive, _, _ = load_hive(volume, disk, index, row)
        rules = tzi_rules(registry.values(registry.open_path(hive, f"{ZONES_KEY}\\{key_name}")).get("TZI"))
    except Exception:
        return None
    if rules is None:
        return None
    try:
        dynamic = dynamic_rules(volume, disk, index, system_path, key_name)
    except Exception:
        dynamic = None
    return {"source": "Windows registry", "name": key_name, **rules, "dynamic": dynamic}

MAX_DYNAMIC_YEARS = 400


def tzi_rules(tzi) -> dict | None:
    """A TZI value (Bias, StandardBias, DaylightBias, StandardDate, DaylightDate: SYSTEMTIMEs) as the offsets and
    rules zoneofrecord.py applies, or None when it is not one."""
    if not isinstance(tzi, (bytes, bytearray)) or len(tzi) < 44:
        return None
    bias, standard, daylight = (_signed(x) for x in struct.unpack_from("<III", tzi, 0))
    rules = {"daylight": transition_fields(tzi[28:44], "systemtime"),
             "standard": transition_fields(tzi[12:28], "systemtime")}
    usable = bool(rules["daylight"] and rules["standard"])
    return {"standard_offset": -(bias + standard), "daylight_offset": -(bias + daylight) if usable else None,
            "rules": rules if usable else None}


def dynamic_rules(volume, disk, index, system_path: str, key_name: str, notes: list | None = None) -> dict | None:
    """The zone's per-year rules ("Dynamic DST" under its key in the same installation's SOFTWARE hive): {"first",
    "last", "years": {year: tzi_rules}}, or None. Windows applies a year's own rules where it has them, the first
    year's before them and the last year's after (US Eastern: before 2007 daylight time ran from April to October)."""
    folder = system_path.rpartition("/")[0]
    row = _lookup(index, f"{folder}/SOFTWARE")
    if row is None or row["kind"] != "file":
        return None
    hive, _, _ = load_hive(volume, disk, index, row)
    try:
        key = registry.open_path(hive, f"{ZONES_KEY}\\{key_name}\\Dynamic DST", notes)
    except Exception:
        return None
    values = registry.values(key, notes, limit=MAX_DYNAMIC_YEARS + 3)
    first, last = values.get("FirstEntry"), values.get("LastEntry")
    if not isinstance(first, int) or not isinstance(last, int) or not 1600 <= first <= last <= 3000:
        return None
    years = {}
    for name, data in values.items():
        if isinstance(name, str) and name.isdigit() and first <= int(name) <= last:
            rules = tzi_rules(data)
            if rules is not None:
                years[int(name)] = rules
    return {"first": first, "last": last, "years": years} if years else None


def earlier_values(volume, disk, index, system_path: str, key, notes: list | None = None) -> list[dict]:
    """The TimeZoneInformation names whose data cells still end in an earlier, longer value, each with the zones of
    this installation that fit it (same length, same ending)."""
    out, zones = [], None
    for value in key.values():
        if value.name not in EARLIER_VALUES:
            continue
        found = remains(value)
        if found is None:
            continue
        fragment, covered = found
        if zones is None:
            zones = _zone_list(volume, disk, index, system_path, notes) or {}
        length = covered + len(fragment)
        fits = {}
        for alias, (name, standard, daylight) in zones.items():
            if len(alias) == length and alias.endswith(fragment):
                fits.setdefault(name, {"name": name, "standard_offset": standard, "daylight_offset": daylight})
        out.append({"value": value.name, "remains": fragment, "covered": covered, "candidates": list(fits.values()),
                    "zones_read": bool(zones)})
    return out


def _tzif_rule(data: bytes) -> str | None:
    """The POSIX TZ rule at the end of a TZif version 2+ file (e.g. "CST6CDT,M3.2.0,M11.1.0"), or None."""
    if data[:4] != b"TZif" or data[4:5] not in (b"2", b"3", b"4") or not data.endswith(b"\n"):
        return None
    start = data.rfind(b"\n", 0, len(data) - 1)
    rule = data[start + 1:-1]
    try:
        return rule.decode("ascii") if start >= 0 and len(rule) < 200 else None
    except UnicodeDecodeError:
        return None


def unix(volume, disk, index) -> dict | None:
    """The zone of a Linux or macOS system from /etc/localtime and /etc/timezone, or None if neither exists."""
    for etc in ("/etc", "/private/etc"):
        localtime = index.lookup(f"{etc}/localtime")
        timezone_file = index.lookup(f"{etc}/timezone")
        if localtime is not None or timezone_file is not None:
            break
    else:
        return None
    finding = {"source": "Unix zoneinfo", "artifact": None, "name": None, "rule": None, "notes": []}
    if localtime is not None and not localtime["deleted"]:
        finding["artifact"] = localtime["path"]
        target = localtime["link"]
        if localtime["kind"] == "symlink" and target:
            finding["link"] = target
            name = target.split("zoneinfo/", 1)[1] if "zoneinfo/" in target else None
            finding["name"] = name
            # normalised: systemd writes ../usr/share/zoneinfo/X, which the index holds as /usr/share/zoneinfo/X (the
            # engineering review's D-207: the rule was never read, and the note said the target was not on the volume)
            from . import linkpath

            # resolved a component at a time, as the kernel does: a linked folder on the way changes where ".."
            # leads (our commit security review of 91f5ef73; D-207 normalised the text alone)
            def live(path):     # as the rest of this reader: a deleted entry is not the system's (de61eb15's review)
                return next((r for r in index.lookup_all(path) if not r["deleted"]), None)

            where, why = linkpath.resolve(live, localtime["path"], 8)
            resolved = live(where) if where is not None else None
            if resolved is not None and resolved["kind"] == "file" and resolved["size"] <= MAX_SMALL_FILE:
                finding["rule"] = _tzif_rule(_read(volume, disk, resolved, MAX_SMALL_FILE))
            elif resolved is None:      # the walk's own reason where it stopped (a loop of links, a missing folder)
                finding["notes"].append(f"the link's target {target} is not read: {why}" if why else
                                        f"the link's target {target} is not on this volume")
        elif localtime["kind"] == "file" and localtime["size"] <= MAX_SMALL_FILE:
            finding["rule"] = _tzif_rule(_read(volume, disk, localtime, MAX_SMALL_FILE))
            finding["notes"].append("/etc/localtime is a copy, not a link: the zone's name is not recorded in it; "
                                    "the rule is what it describes")
    if timezone_file is not None and not timezone_file["deleted"] and timezone_file["size"] <= 4096:
        text = _read(volume, disk, timezone_file, 4096).decode("utf-8", "replace").strip()
        finding["timezone_file"] = text
        if finding["name"] is None:
            finding["name"] = text
            finding["artifact"] = finding["artifact"] or timezone_file["path"]
        elif text and text != finding["name"]:
            finding["notes"].append(f"{timezone_file['path']} says {text!r}, which differs from /etc/localtime")
    if not (finding["name"] or finding["rule"]):
        return None
    written = _as_ns(localtime["mtime"]) if localtime is not None else None
    return _named(finding, written) if finding["name"] else finding


ZONE_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_+\-]*(?:/[A-Za-z0-9_+\-]+){0,3}")
CLOCK_NOT_SET_BEFORE = 2008      # Android and the iPhone appeared in 2007-2008: earlier write times are a clock not set


def _as_ns(value) -> int | None:
    """An index time (ns since 1970, or decimal text outside 64 bits) as an int."""
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def zone_offsets(name, written_ns: int | None = None) -> dict | None:
    """A tz database zone's standard and daylight offsets (minutes east of UTC) in the year `written_ns` falls in (this
    year if that is not a real date), and the offset in effect then; None for a name the database does not have."""
    import zoneinfo

    if not isinstance(name, str) or len(name) > 64 or not ZONE_NAME.fullmatch(name):
        return None
    try:
        zone = zoneinfo.ZoneInfo(name)
    except (zoneinfo.ZoneInfoNotFoundError, ValueError, OSError):
        return None
    when = None
    if written_ns is not None:
        try:
            when = bounded.utc(written_ns / 1e9)
        except (OverflowError, OSError, ValueError):
            when = None
    real = when is not None and when.year >= CLOCK_NOT_SET_BEFORE
    year = when.year if real else datetime.now(_utc_tz.utc).year
    seen = []
    for month in (1, 7):
        local = datetime(year, month, 15, 12, tzinfo=zone)
        offset, dst = local.utcoffset(), local.dst()
        seen.append((int((offset - dst).total_seconds() // 60), int(offset.total_seconds() // 60), bool(dst)))
    standard = seen[0][0]
    daylight = next((total for _, total, dst in seen if dst), None)
    then = int(when.astimezone(zone).utcoffset().total_seconds() // 60) if real else None
    return {"standard_offset": standard, "daylight_offset": daylight, "offset_then": then, "rules_year": year}


def _named(finding: dict, written_ns: int | None) -> dict:
    offsets = zone_offsets(finding.get("name"), written_ns)
    if offsets:
        finding.update(offsets)
    elif finding.get("name"):
        finding["notes"].append(f"{finding['name']!r} is not a zone in this computer's tz database: no offsets shown")
    return finding


def _time_note(finding: dict, written_ns: int | None, what: str) -> None:
    if written_ns is None:
        return
    year = bounded.utc(max(written_ns, 0) / 1e9).year if written_ns < 1 << 62 else 9999
    if year < CLOCK_NOT_SET_BEFORE:
        finding["notes"].append(f"{what} was written at a {year} date: the device's clock was not set yet (it counts "
                                f"from 1970 or 2000 until it gets the time), so that write time is not real time")


def ios(volume, disk, index) -> dict | None:
    """An iOS device's zone: the localtime link under /private/var/db/timezone (or /db/timezone on the data volume
    alone) and the Settings app's date and time preferences."""
    from . import plists

    for base in ("/private/var", ""):
        link = _lookup(index, f"{base}/db/timezone/localtime")
        prefs = _lookup(index, f"{base}/mobile/Library/Preferences/com.apple.preferences.datetime.plist")
        if link is not None or prefs is not None:
            break
    else:
        return None
    finding = {"source": "iOS", "artifact": None, "name": None, "notes": []}
    written = None
    if link is not None and link["kind"] == "symlink" and link["link"]:
        finding["artifact"], finding["link"] = link["path"], link["link"]
        finding["name"] = link["link"].split("zoneinfo/", 1)[1] if "zoneinfo/" in link["link"] else None
        written = _as_ns(link["mtime"])
        finding["written"] = written
    if prefs is not None and prefs["kind"] == "file" and prefs["size"] <= MAX_SMALL_FILE:
        finding["settings"] = prefs["path"]
        try:
            data = plists.loads(_read(volume, disk, prefs, MAX_SMALL_FILE))
        except Exception:   # plistlib raises several kinds on a damaged or crafted plist
            finding["notes"].append(f"{prefs['path']} could not be read as a property list")
            data = {}
        if isinstance(data, dict):
            city = data.get("timezone")
            finding["settings_city"] = city if isinstance(city, str) else None
            chosen = data.get("timezoneset")
            finding["zone_chosen"] = chosen if isinstance(chosen, bool) else None
        if finding["artifact"] is None:
            finding["artifact"] = prefs["path"]
    if not finding["name"] and not finding.get("settings_city"):
        return None
    _time_note(finding, written, "the localtime link")
    return _named(finding, written)


ANDROID_ROOTS = ("", "/data")      # the userdata volume alone, or a whole Android file system (a collection)
MAX_SETTINGS = 32 << 20


def _protobuf_properties(data: bytes) -> dict:
    """persistent_properties (Android 9 and later): PersistentProperties { repeated Record properties = 1 }, each
    Record { string name = 1; string value = 2; }. Unknown fields are skipped; anything malformed ends the read."""
    def varint(buf, pos):
        value = shift = 0
        while pos < len(buf) and shift < 64:
            byte = buf[pos]
            pos += 1
            value |= (byte & 0x7F) << shift
            if not byte & 0x80:
                return value, pos
            shift += 7
        raise ValueError("bad varint")

    def fields(buf):
        pos = 0
        while pos < len(buf):
            key, pos = varint(buf, pos)
            kind = key & 7
            if kind == 0:
                _, pos = varint(buf, pos)
            elif kind == 2:
                length, pos = varint(buf, pos)
                if pos + length > len(buf):
                    raise ValueError("field past the end")
                yield key >> 3, buf[pos:pos + length]
                pos += length
            elif kind == 1:
                pos += 8
            elif kind == 5:
                pos += 4
            else:
                raise ValueError(f"wire type {kind}")

    found = {}
    try:
        for number, record in fields(data):
            if number != 1:
                continue
            item = dict(fields(record))
            if 1 in item:
                found[item[1].decode("utf-8", "replace")] = item.get(2, b"").decode("utf-8", "replace")
    except ValueError:
        pass
    return found


def _xml_settings(data: bytes, wanted) -> dict:
    """{name: value} of the wanted <setting name=".." value=".."/> elements, in one pass over the file: each element
    is cut at its '>' before its attributes are matched, so a file of unclosed elements costs linear time, not a
    search from every '<setting' to the end (automated security review)."""
    found = {}
    pos = 0
    while len(found) < len(wanted):
        start = data.find(b"<setting ", pos)
        if start < 0:
            break
        end = data.find(b">", start)
        if end < 0:
            break
        element = data[start:end]
        pos = end
        name = re.search(rb' name="([^"]{1,64})"', element)
        value = re.search(rb' value="([^"]{0,16})"', element)
        key = name.group(1).decode("ascii", "replace") if name else None
        if key in wanted and key not in found and value:
            found[key] = value.group(1).decode("ascii", "replace")
    return found


def _abx_settings(data: bytes, wanted) -> dict:
    """The value of each wanted <setting name=... value=...> in an Android Binary XML settings file (abx.py)."""
    found = {}
    for event in abx.events(data):
        if event[0] == "start" and event[1] == "setting":
            name, value = event[2].get("name"), event[2].get("value")
            if name in wanted and name not in found and value is not None:
                found[name] = value
                if len(found) == len(wanted):
                    break
    return found


def _settings(volume, disk, index, root: str, finding: dict) -> None:
    """auto_time_zone and auto_time: the zone and the time from the network (1) or set by hand (0)."""
    import sqlite3

    wanted = ("auto_time_zone", "auto_time")
    xml = _lookup(index, f"{root}/system/users/0/settings_global.xml")
    if xml is not None and xml["kind"] == "file" and xml["size"] <= MAX_SETTINGS:
        data = _read(volume, disk, xml, MAX_SETTINGS)
        finding["settings"] = xml["path"]
        if abx.is_abx(data):                    # Android Binary XML: Android 12 and later
            try:
                found = _abx_settings(data, wanted)
            except abx.AbxError as exc:
                finding["notes"].append(f"{xml['path']} is Android Binary XML and could not be read: {exc}")
                return
            finding["notes"].append(f"{xml['path']} is Android Binary XML (Android 12 and later), read as AOSP "
                                    f"defines it")
        else:
            found = _xml_settings(data, wanted)
        for name, value in found.items():
            finding[name] = value == "1"
        return
    db = _lookup(index, f"{root}/data/com.android.providers.settings/databases/settings.db")
    if db is None or db["kind"] != "file" or db["size"] > MAX_SETTINGS:
        return
    finding["settings"] = db["path"]
    from .sqlitewal import open_bytes

    wal_row = _lookup(index, db["path"] + "-wal")
    wal = _read(volume, disk, wal_row, MAX_SETTINGS) if wal_row is not None and wal_row["kind"] == "file" and \
        0 < wal_row["size"] <= MAX_SETTINGS else b""
    connection = None
    try:
        connection, replayed = open_bytes(_read(volume, disk, db, MAX_SETTINGS), wal)
        if wal:
            finding["settings_wal"] = {"path": wal_row["path"], "frames": replayed.frames,
                                       "applied": replayed.applied, "pages": replayed.pages}
            finding["notes"] += [f"{wal_row['path']}: {note}" for note in replayed.notes]
        tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        for table in ("global", "system", "secure"):     # global since Android 4.2; system before
            if table not in tables:
                continue
            for name, value in connection.execute(f"SELECT name, value FROM {table} WHERE name IN (?, ?)", wanted):
                if name in wanted and name not in finding:
                    finding[name] = str(value) == "1"
    except sqlite3.Error as exc:
        finding["notes"].append(f"{db['path']} could not be read: {exc}")
    finally:
        if connection is not None:
            connection.close()


def android(volume, disk, index) -> dict | None:
    """An Android device's zone from its persist.sys.timezone property and the settings provider."""
    for root in ANDROID_ROOTS:
        single = _lookup(index, f"{root}/property/persist.sys.timezone")
        combined = _lookup(index, f"{root}/property/persistent_properties")
        if single is not None or combined is not None:
            break
    else:
        return None
    finding = {"source": "Android property", "artifact": None, "name": None, "notes": []}
    written = None
    if single is not None and single["kind"] == "file" and single["size"] <= 4096:
        finding["artifact"] = single["path"]
        finding["name"] = _read(volume, disk, single, 4096).decode("utf-8", "replace").strip("\x00\n ")
        written = _as_ns(single["mtime"])
    if combined is not None and combined["kind"] == "file" and combined["size"] <= MAX_SMALL_FILE:
        value = _protobuf_properties(_read(volume, disk, combined, MAX_SMALL_FILE)).get("persist.sys.timezone")
        if value is not None:
            if finding["name"] is None:
                finding["artifact"], finding["name"], written = combined["path"], value, _as_ns(combined["mtime"])
            elif value != finding["name"]:
                finding["notes"].append(f"{combined['path']} says {value!r}, {single['path']} {finding['name']!r}")
    if not finding["name"]:
        return None
    finding["written"] = written
    _settings(volume, disk, index, root, finding)
    _time_note(finding, written, "persist.sys.timezone")
    return _named(finding, written)


MAX_EXFAT_ENTRIES = 500_000


def exfat(volume, index) -> dict | None:
    """The UTC offsets recorded with an exFAT volume's timestamps: each is the zone of the device that wrote that
    time (a camera, phone or computer), so a volume can show several."""
    from collections import Counter

    from .exfat import ExfatError

    offsets, without, read, failed = Counter(), 0, 0, 0
    for row in index.db.execute("SELECT ref FROM entries WHERE ref IS NOT NULL LIMIT ?", (MAX_EXFAT_ENTRIES,)):
        try:
            entry = volume.fs.entry_at(row["ref"] if hasattr(row, "keys") else row[0])
        except (ExfatError, ValueError, OSError):
            failed += 1
            continue
        read += 1
        for time, offset in zip((entry.btime, entry.mtime, entry.atime), entry.offsets):
            if time is None:
                continue
            if offset is None:
                without += 1
            else:
                offsets[offset] += 1
    if not offsets and not without:
        return None
    finding = {"source": "exFAT timestamps", "artifact": f"{read} directory entries",
               "offsets": {str(minutes): count for minutes, count in offsets.most_common()},
               "without_offset": without, "notes": []}
    if any(int(minutes) > 0 for minutes in finding["offsets"]):
        finding["notes"].append("macOS writes these offsets with the sign inverted, and shifts the stored local time to "
                                "match, so the UTC times are right but a Mac at UTC-04:00 records +04:00 (seen on "
                                "macOS 27.0.1 and in 2012 Mac-written evidence): a positive offset here may be a Mac "
                                "west of Greenwich")
    if failed:
        finding["notes"].append(f"{failed} entries could not be read again")
    if read >= MAX_EXFAT_ENTRIES:
        finding["notes"].append(f"only the first {MAX_EXFAT_ENTRIES} entries were read")
    return finding


def find(volume, disk, index, history: bool = False) -> list[dict]:
    """Every time zone setting found on one volume, whatever its file system: each Windows installation's SYSTEM hive
    (a collection or an archive can hold one too), a Unix /etc, and exFAT's per-timestamp offsets. `history`: also
    each Windows installation's zone history from its System log (the timezone command; not the zone of record)."""
    hives, more = system_hives(index)
    found = []
    for row in hives:
        try:
            found.append(windows(volume, disk, index, row, history=history))
        except Exception as exc:   # a crafted hive can fail anywhere in the parser (struct.error, IndexError, ...)
            # One unreadable or planted file must not hide the others: report it and go on.
            message = str(exc) if isinstance(exc, (TimezoneError, registry.HiveError, files.ContentsUnavailable)) \
                else f"the hive cannot be read: {type(exc).__name__}: {exc}"
            found.append({"source": "Windows registry", "artifact": row["path"], "location": location(row["path"]),
                          "error": message, "notes": []})
    if more:
        found.append({"source": "Windows registry", "artifact": None, "location": "elsewhere", "notes": [],
                      "error": f"more than {MAX_HIVES} files are named .../System32/config/SYSTEM; only the first "
                               f"{MAX_HIVES} (Windows' own locations first) were read"})
    if volume.fs_type == "exfat":
        result = exfat(volume, index)
        if result:
            found.append(result)
    for detect, source in ((unix, "Unix zoneinfo"), (ios, "iOS"), (android, "Android property")):
        try:
            result = detect(volume, disk, index)
        except files.ContentsUnavailable as exc:
            result = {"source": source, "artifact": None, "error": str(exc), "notes": []}
        if result:
            found.append(result)
    return found
