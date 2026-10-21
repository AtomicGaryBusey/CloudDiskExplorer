"""The time zone a system was set to, read from the evidence itself, with the artifact it came from.

Timestamps in logs, documents and many file formats are local time; to put them on one clock, an examiner needs the
zone the system used. Each finding names its source (a registry key and its last-write time, a symlink, a file), so
it can be checked and cited.

- Windows: the SYSTEM hive (transaction logs replayed, see registry.py), `Select\\Current` to the control set in
  use, then `Control\\TimeZoneInformation`: the zone's key name (Vista and later) or standard name, its bias, the
  daylight-saving rules, and ActiveTimeBias, the offset in effect when Windows last wrote the key.
- Linux and macOS: /etc/localtime (a symlink into a zoneinfo folder names the zone; a copied file still ends with a
  POSIX TZ rule in TZif version 2 and later) and /etc/timezone (Debian and Ubuntu).
"""

from __future__ import annotations

import struct

from . import files, registry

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
    others = index.db.execute("SELECT * FROM entries WHERE deleted = 0 AND kind = 'file' AND lower(name) = ? "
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
    logs, log_paths = [], []
    for suffix in (".LOG", ".LOG1", ".LOG2"):
        log_row = _lookup(index, row["path"] + suffix)
        if log_row is not None and log_row["kind"] == "file" and log_row["size"]:
            logs.append(_read(volume, disk, log_row, MAX_HIVE_READ))
            log_paths.append(log_row["path"])
    hive, replayed = registry.open_hive(primary, logs)
    return hive, replayed, log_paths


def replay_json(replayed) -> dict:
    return {"dirty": replayed.dirty, "format": replayed.format, "applied": replayed.applied, "notes": replayed.notes}


def windows(volume, disk, index, row) -> dict:
    """The Windows time zone from one SYSTEM hive (`row`, its index entry) and its transaction logs."""
    hive_path = row["path"]
    hive, replayed, log_paths = load_hive(volume, disk, index, row)
    finding = {"source": "Windows registry", "artifact": hive_path, "location": location(hive_path), "logs": log_paths,
               "replay": replay_json(replayed), "notes": []}
    try:
        select = {v.name: v.value for v in hive.open("Select").values()}
        current = int(select["Current"])
    except Exception:
        raise TimezoneError(f"{hive_path} has no Select\\Current value: not a SYSTEM hive, or damaged") from None
    key_path = f"ControlSet{current:03}\\Control\\TimeZoneInformation"
    try:
        key = hive.open(key_path)
    except Exception:
        raise TimezoneError(f"{hive_path} has no {key_path} key") from None
    values = {}
    for value in key.values():
        try:
            values[value.name] = value.value
        except Exception:
            finding["notes"].append(f"value {value.name!r} could not be read")
    bias = _signed(values.get("Bias"))
    if not isinstance(bias, int):
        raise TimezoneError(f"{key_path} has no Bias value")
    standard_bias = _signed(values.get("StandardBias", 0)) or 0
    daylight_bias = _signed(values.get("DaylightBias", 0)) or 0
    active = _signed(values.get("ActiveTimeBias"))
    daylight_rule = transition_rule(values.get("DaylightStart"))
    standard_rule = transition_rule(values.get("StandardStart"))
    finding.update(
        key=key_path, written=registry.filetime_ns(key.timestamp), control_set=current,
        name=values.get("TimeZoneKeyName") or values.get("StandardName"),
        standard_name=values.get("StandardName"), daylight_name=values.get("DaylightName"),
        # Windows biases are minutes WEST of UTC (local time + bias = UTC); offsets here are minutes east.
        standard_offset=-(bias + standard_bias),
        daylight_offset=-(bias + daylight_bias) if daylight_rule else None,
        active_offset=-active if isinstance(active, int) else None,
        daylight_starts=daylight_rule, standard_starts=standard_rule,
        dynamic_daylight_disabled=bool(values.get("DynamicDaylightTimeDisabled")) if
        "DynamicDaylightTimeDisabled" in values else None,
        real_time_is_universal=bool(values.get("RealTimeIsUniversal")) if "RealTimeIsUniversal" in values else None,
    )
    if isinstance(finding["name"], str) and finding["name"].startswith("@"):
        finding["notes"].append("the zone's names are resource references (@tzres.dll,-N); TimeZoneKeyName is its name")
    return finding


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
            resolved = index.lookup(target if target.startswith("/") else f"{etc}/{target}")
            if resolved is not None and resolved["kind"] == "file" and resolved["size"] <= MAX_SMALL_FILE:
                finding["rule"] = _tzif_rule(_read(volume, disk, resolved, MAX_SMALL_FILE))
            elif resolved is None:
                finding["notes"].append(f"the link's target {target} is not on this volume")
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
    return finding if finding["name"] or finding["rule"] else None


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


def find(volume, disk, index) -> list[dict]:
    """Every time zone setting found on one volume, whatever its file system: each Windows installation's SYSTEM hive
    (a collection or an archive can hold one too), a Unix /etc, and exFAT's per-timestamp offsets."""
    hives, more = system_hives(index)
    found = []
    for row in hives:
        try:
            found.append(windows(volume, disk, index, row))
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
    result = unix(volume, disk, index)
    if result:
        found.append(result)
    return found
