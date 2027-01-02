"""Every time on two clocks: UTC, and the local time of the machine or medium it belongs to.

File systems record times one of two ways. NTFS, ReFS, ext, XFS, APFS and HFS+ record UTC; a local time needs the zone
the system was set to. FAT records the writer's wall clock with no zone, and exFAT does when an entry has no UTC
offset; UTC needs that zone. exFAT entries with an offset, and UDF and ISO 9660 times, record both.

A volume's zone of record comes, in this order, from:

1. the examiner (`cdexp zone DISK [-v LABEL] ZONE`, kept in zones.json beside sources.json): the only source for
   removable media, whose own volume holds no system to read a zone from;
2. the system on the volume: what `cdexp timezone` finds there (a Windows SYSTEM hive's TimeZoneInformation, applied
   with its own daylight-saving rules, as Windows itself shows times; or a named tz database zone from /etc/localtime,
   Android or iOS);
3. the system on another volume of the same disk that is already indexed (a Windows data partition, the EFI partition).

Nothing is assumed: with no zone, a UTC time has no local companion and a wall-clock time no UTC one, and each says
so. Each pair says what it rests on: "recorded" (the volume recorded it), or the zone and where it came from. A
wall-clock time in the hour a daylight-saving change repeats is ambiguous, and one in the hour it skips never
happened on that clock: both are flagged, never silently resolved.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

NS = 1_000_000_000
MAX_OFFSET = 14 * 60     # minutes: no clock is further from UTC
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
FIXED = re.compile(r"(?:UTC|GMT)?\s*([+-])(\d{1,2})(?::?(\d{2}))?")
ZONE_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_+-]*(/[A-Za-z0-9_+-]+){0,3}")


class ZoneError(ValueError):
    pass


# -- zones -----------------------------------------------------------------------------------------

@dataclass
class Zone:
    """A zone and where it came from. `name` is a tz database name, a fixed UTC offset, or a Windows zone's name."""
    name: str
    source: str
    _tz: object = None              # a zoneinfo.ZoneInfo, or a fixed timezone
    _windows: dict | None = None    # standard_offset, daylight_offset, rules

    @property
    def label(self) -> str:
        """The zone's name as a reader should take it. A Windows zone is named by its standard time ("Central Standard
        Time") even in the months it is on daylight time, and readers took that name for UTC-06:00 while UTC-05:00
        was applied (the MCP server's round r1216): its two offsets and that each time takes its date's are said."""
        windows = self._windows
        if windows is None or not isinstance(windows.get("standard_offset"), int):
            return self.name

        def utc(minutes: int) -> str:
            sign = "+" if minutes >= 0 else "-"
            return f"UTC{sign}{abs(minutes) // 60:02d}:{abs(minutes) % 60:02d}"
        if windows.get("daylight_offset") is None:
            return f"{self.name} (Windows' name for the zone: {utc(windows['standard_offset'])}, no daylight saving)"
        return (f"{self.name} (Windows' name for the zone: {utc(windows['standard_offset'])}, "
                f"{utc(windows['daylight_offset'])} in daylight saving time; each time takes the offset of its date)")

    def offset_at_utc(self, ns: int) -> int:
        """Minutes east of UTC on this clock at the UTC instant `ns`."""
        if self._windows is not None:
            return _windows_offset_utc(self._windows, ns)
        moment = EPOCH + timedelta(microseconds=ns // 1000)
        return int(moment.astimezone(self._tz).utcoffset().total_seconds() // 60)

    def offsets_at_wall(self, ns: int) -> list[int]:
        """The offsets a wall-clock time `ns` (as if UTC) can have on this clock: one, two (a repeated hour), or none
        (a skipped hour)."""
        if self._windows is not None:
            return _windows_offsets_wall(self._windows, ns)
        wall = (EPOCH + timedelta(microseconds=ns // 1000)).replace(tzinfo=None)
        found = []
        for fold in (0, 1):
            local = wall.replace(tzinfo=self._tz, fold=fold)
            offset = int(local.utcoffset().total_seconds() // 60)
            back = local.astimezone(timezone.utc).astimezone(self._tz).replace(tzinfo=None)   # a skipped hour moves
            if back == wall and offset not in found:
                found.append(offset)
        return found


def parse(text: str, source: str) -> Zone:
    """A zone the examiner names: a tz database name ('America/Chicago') or a fixed offset ('UTC-05:00', '+0530')."""
    text = (text or "").strip()
    fixed = FIXED.fullmatch(text)
    if fixed:
        minutes = (int(fixed[2]) * 60 + int(fixed[3] or 0)) * (-1 if fixed[1] == "-" else 1)
        if abs(minutes) > 14 * 60:
            raise ZoneError(f"{text!r} is not a UTC offset (at most 14 hours)")
        return Zone(_offset_text(minutes), source, timezone(timedelta(minutes=minutes)))
    if text.upper() in ("UTC", "Z", "GMT"):
        return Zone("UTC", source, timezone.utc)
    if not ZONE_NAME.fullmatch(text) or ".." in text:
        raise ZoneError(f"{text!r} is not a zone: name a tz database zone (America/Chicago) or an offset (UTC-05:00)")
    import zoneinfo

    try:
        return Zone(text, source, zoneinfo.ZoneInfo(text))
    except Exception:
        if not zoneinfo.available_timezones():
            raise ZoneError(f"{text!r}: this computer has no tz database (install the tzdata package, which "
                            "Cloud Disk Explorer depends on)") from None
        raise ZoneError(f"{text!r} is not a zone in this computer's tz database") from None


def from_finding(finding: dict, source: str) -> Zone | None:
    """The zone a `timezone` finding names: Windows rules as Windows applies them, else a tz database name."""
    if finding.get("error"):
        return None
    if finding.get("source") == "Windows registry" and isinstance(finding.get("standard_offset"), int):
        # A hive's Bias is any 32-bit value: offsets no clock has (more than 14 hours) are not a zone (automated
        # security review: they overflowed the date arithmetic).
        if abs(finding["standard_offset"]) > MAX_OFFSET:
            return None
        rules = finding.get("rules") or {}
        usable = rules.get("daylight") and rules.get("standard") and isinstance(finding.get("daylight_offset"), int) \
            and abs(finding["daylight_offset"]) <= MAX_OFFSET
        dynamic = finding.get("dynamic")
        if dynamic and isinstance(dynamic.get("years"), dict):    # JSON (the index's cache) keys years as text
            try:
                dynamic = {**dynamic, "years": {int(y): v for y, v in dynamic["years"].items()}}
            except (TypeError, ValueError):
                dynamic = None
        if dynamic and not all(abs(y["standard_offset"]) <= MAX_OFFSET and (y["daylight_offset"] is None or
                                                                         abs(y["daylight_offset"]) <= MAX_OFFSET)
                               for y in dynamic.get("years", {}).values()):
            dynamic = None
        return Zone(str(finding.get("name") or "Windows zone"), source, _windows={
            "standard_offset": finding["standard_offset"],
            "daylight_offset": finding["daylight_offset"] if usable else None,
            "rules": rules if usable else None, "dynamic": dynamic})
    name = finding.get("name")
    if isinstance(name, str) and name:
        try:
            return parse(name, source)
        except ZoneError:
            return None
    return None


# -- Windows daylight-saving rules ----------------------------------------------------------------------

def _transition(rule: dict, year: int) -> datetime | None:
    """A rule's transition in `year`, as a naive wall-clock datetime (Windows' SYSTEMTIME rules: the nth weekday of a
    month, 5 being the last, at a time of day; or a fixed date in one year)."""
    if rule["year"]:
        if rule["year"] != year:
            return None
        try:
            return datetime(year, rule["month"], rule["day"], rule["hour"], rule["minute"])
        except ValueError:
            return None
    first = datetime(year, rule["month"], 1)
    shift = (rule["weekday"] - (first.weekday() + 1) % 7) % 7     # Python's Monday is 0, Windows' Sunday is
    day = first + timedelta(days=shift + 7 * (rule["day"] - 1))
    while day.month != rule["month"]:           # week 5 means the last one in the month
        day -= timedelta(days=7)
    return day.replace(hour=rule["hour"], minute=rule["minute"])


def _windows_bounds(zone: dict, year: int):
    """(daylight starts, daylight ends) in `year` as wall-clock datetimes (start on standard time, end on daylight
    time, as Windows reads them), or None without daylight saving that year."""
    rules = zone.get("rules")
    if not rules:
        return None
    start, end = _transition(rules["daylight"], year), _transition(rules["standard"], year)
    return (start, end) if start and end else None


def _for_year(zone: dict, year: int) -> dict:
    """The rules Windows applies in `year`: the zone's own, or its per-year (Dynamic DST) rules, the first year's
    before them and the last year's after."""
    dynamic = zone.get("dynamic")
    if not dynamic or not dynamic.get("years"):
        return zone
    years = dynamic["years"]
    wanted = min(max(year, dynamic["first"]), dynamic["last"])
    earlier = [y for y in years if y <= wanted]       # a year with no entry of its own keeps the one before it
    return years[max(earlier)] if earlier else years[min(years)]


def _windows_offset_utc(zone: dict, ns: int) -> int:
    moment = EPOCH + timedelta(microseconds=ns // 1000)
    zone = _for_year(zone, (moment + timedelta(minutes=zone["standard_offset"])).year)
    standard, daylight = zone["standard_offset"], zone.get("daylight_offset")
    bounds = _windows_bounds(zone, (moment + timedelta(minutes=standard)).year)
    if not bounds or daylight is None:
        return standard
    start = bounds[0] - timedelta(minutes=standard)     # the UTC instants of the two changes
    end = bounds[1] - timedelta(minutes=daylight)
    utc = moment.replace(tzinfo=None)
    in_daylight = start <= utc < end if start < end else not end <= utc < start   # the southern hemisphere wraps
    return daylight if in_daylight else standard


def _windows_offsets_wall(zone: dict, ns: int) -> list[int]:
    year_zone = _for_year(zone, (EPOCH + timedelta(microseconds=ns // 1000)).year)
    standard, daylight = year_zone["standard_offset"], year_zone.get("daylight_offset")
    if year_zone.get("rules") is None or daylight is None:
        return [standard]
    found = []
    for offset in (daylight, standard):
        utc_ns = ns - offset * 60 * NS
        if _windows_offset_utc(zone, utc_ns) == offset and offset not in found:
            found.append(offset)
    return found


# -- a time on both clocks ------------------------------------------------------------------------------

def _offset_text(minutes: int) -> str:
    sign = "-" if minutes < 0 else "+"
    return f"{sign}{abs(minutes) // 60:02}:{abs(minutes) % 60:02}"


def _iso(ns: int, offset: int | None) -> str:
    """ISO 8601 on a local clock, with 7 fractional digits (100 ns, as `stat` prints): ±hh:mm for a known offset,
    nothing for a wall-clock time whose zone is unknown (a string with no zone claims none)."""
    seconds, rest = divmod(int(ns), NS)
    try:
        whole = (EPOCH + timedelta(seconds=seconds + (offset or 0) * 60)).strftime("%Y-%m-%dT%H:%M:%S")
    except (OverflowError, ValueError):
        return f"(out of range: {ns} ns since 1970)"
    fraction = f".{rest:09d}" if rest % 100 else f".{rest // 100:07d}"
    return whole + fraction + ("" if offset is None else _offset_text(offset))


def pair(ns, wall: bool, zone: Zone | None, recorded_offset: int | None = None, mac: str | None = None) -> dict | None:
    """As _pair; a time a local clock cannot hold (near year 1 or 9999, as forged NTFS times can be) gets its UTC alone
    and a note instead of an error. `mac` (exFAT): "entry" when macOS evidently wrote the entry, "volume" when macOS
    wrote others on the volume: macOS records the offset with its sign inverted."""
    try:
        return _pair(ns, wall, zone, recorded_offset, mac)
    except (OverflowError, ValueError):
        return {"utc": None if wall else _utc(int(ns)), "local": None, "basis": "out of range",
                "note": "outside the dates a local clock can show (years 1 to 9999)"}


def _pair(ns, wall: bool, zone: Zone | None, recorded_offset: int | None = None, mac: str | None = None) -> dict | None:
    """A time on both clocks: {"utc", "local", "basis", "note"?}. `wall`: the volume recorded the writer's wall clock
    (FAT, exFAT without an offset), stored as if UTC; `recorded_offset`: the offset the volume recorded with it."""
    if ns is None:
        return None
    ns = int(ns)
    if recorded_offset is not None:        # exFAT with an offset: UTC and local both recorded
        # macOS records the offset with its sign inverted and shifts the stored local time to match, so the UTC is
        # right but the writer's clock was at the opposite offset (cli.md, exFAT and macOS; seen on macOS 27.0.1).
        if mac == "entry" and recorded_offset:
            return {"utc": _utc(ns), "local": _iso(ns, -recorded_offset),
                    "basis": f"recorded by macOS, which inverts the offset's sign (it recorded "
                             f"{_offset_text(recorded_offset)}): the writer's clock corrected"}
        if mac == "mirrored":   # not this entry's own evidence: the volume's (MacTraces)
            return {"utc": _utc(ns), "local": _iso(ns, -recorded_offset),
                    "basis": f"recorded {_offset_text(recorded_offset)}, read as macOS's inverted sign: macOS wrote "
                             f"on this volume and other entries recorded {_offset_text(-recorded_offset)} (inferred "
                             f"from the volume, not from this entry)",
                    "note": f"if a writer east of Greenwich wrote this one, its clock read "
                            f"{_iso(ns, recorded_offset)}"}
        found = {"utc": _utc(ns), "local": _iso(ns, recorded_offset), "basis": "recorded"}
        if mac == "volume" and recorded_offset:
            found["note"] = (f"macOS wrote other entries on this volume and inverts the offset's sign: if it wrote this "
                             f"one, the writer's clock read {_iso(ns, -recorded_offset)}")
        return found
    if not wall:
        if zone is None:
            return {"utc": _utc(ns), "local": None, "basis": "UTC recorded; no zone of record for a local time"}
        return {"utc": _utc(ns), "local": _iso(ns, zone.offset_at_utc(ns)),
                "basis": f"UTC recorded; local in {zone.label} ({zone.source})"}
    if zone is None:
        return {"utc": None, "local": _iso(ns, None),
                "basis": "the writer's wall clock recorded, no zone: UTC unknown (set one with cdexp zone)"}
    offsets = zone.offsets_at_wall(ns)
    found = {"basis": f"the writer's wall clock recorded; UTC from {zone.label} ({zone.source})"}
    def at(offset):   # (UTC, local) of the wall clock read at this offset
        utc = ns - offset * 60 * NS
        return _utc(utc), _iso(utc, offset)
    if len(offsets) == 1:
        found["utc"], found["local"] = at(offsets[0])
    elif len(offsets) == 2:
        found["utc"], found["local"] = at(offsets[0])
        other = at(offsets[1])
        found["note"] = (f"an hour {zone.name} repeats when daylight saving ends: also {other[0]} ({other[1]})")
    else:
        found.update(utc=None, local=_iso(ns, None),
                     note=f"an hour {zone.name} skips when daylight saving starts: this clock never showed it")
    return found


def _utc(ns: int) -> str:
    seconds, rest = divmod(int(ns), NS)
    try:
        whole = (EPOCH + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S")
    except (OverflowError, ValueError):
        return f"(out of range: {ns} ns since 1970)"
    return whole + (f".{rest:09d}" if rest % 100 else f".{rest // 100:07d}") + "Z"


# -- which times a volume records how ---------------------------------------------------------------

WALL_CLOCK = {"fat"}                 # every time the writer's local time, no zone
TIME_KEYS = ("btime", "mtime", "ctime", "atime")


def wall_keys(row, fs_type: str | None) -> set:
    """The keys of a row's times the volume recorded as the writer's wall clock (stored as if UTC)."""
    if fs_type in WALL_CLOCK:
        return set(TIME_KEYS)
    if fs_type == "exfat":
        try:
            found = json.loads(row["ntfs"] or "{}").get("utc_offsets")
        except (ValueError, TypeError, IndexError, KeyError):
            found = None
        if found:
            return {key for key, offset in zip(("btime", "mtime", "atime"), found) if offset is None}
    return set()


def wall_to_utc_ns(ns: int, zone: Zone) -> int | None:
    """A wall-clock time's UTC on the zone's clock (the first reading of a repeated hour), or None (a skipped hour,
    or a time outside the years a clock can show: a crafted WebCache time near the end of 9999, west of UTC, raised
    OverflowError and ended browser-history; the engineering review's D-207)."""
    try:
        offsets = zone.offsets_at_wall(int(ns))
    except (OverflowError, ValueError):
        return None
    return int(ns) - offsets[0] * 60 * NS if offsets else None


MAC_NAMES = (".DS_Store", ".fseventsd", ".Spotlight-V100", ".Trashes", ".TemporaryItems", ".apdisk",
             ".VolumeIcon.icns", ".DocumentRevisions-V100")


def mac_written(path: str) -> bool:
    """Whether macOS evidently wrote the entry at `path`: an AppleDouble ._ file, or a folder or file only macOS keeps."""
    parts = path.strip("/").split("/")
    return bool(parts and parts[-1].startswith("._")) or any(part in MAC_NAMES for part in parts)


class MacTraces:
    """macOS wrote on this volume (true as a bool). `mirrored`: the positive offsets P whose -P other entries also
    recorded: there a +P entry is most likely macOS's -P, sign inverted (usb-0716: Windows -04:00, the Mac +04:00)."""

    __slots__ = ("mirrored",)

    def __init__(self, mirrored=frozenset()):
        self.mirrored = frozenset(mirrored)

    def __bool__(self) -> bool:
        return True


MAX_OFFSET_ROWS = 2_000_000    # entries read for the volume's recorded offsets, at most


def _recorded_offsets(index) -> set:
    found = set()
    try:
        rows = index.db.execute("SELECT ntfs FROM entries WHERE ntfs LIKE '%utc_offsets%' LIMIT ?", (MAX_OFFSET_ROWS,))
        for row in rows:
            try:
                found.update(o for o in json.loads(row[0]).get("utc_offsets") or () if isinstance(o, int) and o)
            except (ValueError, TypeError, AttributeError):
                continue
    except Exception:
        pass
    return found


def mac_traces(index):
    """Whether macOS wrote anything on the volume (its AppleDouble files or its own folders): False, or a MacTraces
    with the offsets other writers mirror; asked once per index."""
    known = getattr(index, "_mac_traces", None)
    if known is not None:
        return known
    try:
        marks = ", ".join("?" * len(MAC_NAMES))
        found = index.db.execute(f"SELECT 1 FROM entries WHERE name LIKE '.\\_%' ESCAPE '\\' OR name IN ({marks}) "
                                 f"LIMIT 1", MAC_NAMES).fetchone()
        known = found is not None
    except Exception:
        known = False
    if known:
        offsets = _recorded_offsets(index)
        known = MacTraces(p for p in offsets if p > 0 and -p in offsets)
    try:
        index._mac_traces = known
    except AttributeError:
        pass
    return known


def _mac_kind(path: str, recorded: int, mac_volume) -> str | None:
    """How an exFAT time's recorded offset stands with macOS: "entry" (macOS evidently wrote the entry), "mirrored"
    (macOS wrote on the volume and other entries recorded the mirror offset: inferred), "volume" (macOS wrote on the
    volume, nothing more), or None."""
    mirrored = getattr(mac_volume, "mirrored", frozenset())
    # -P where macOS's +P is mirrored: the other writer's offset, recorded as it was
    return "entry" if mac_written(path) else "mirrored" if recorded in mirrored else \
        None if -recorded in mirrored else "volume" if mac_volume else None


def writer_offsets(row, offsets: list, mac_volume) -> dict | None:
    """The writer's real offsets (minutes east) beside an exFAT entry's recorded `offsets`, where macOS's inverted
    sign is identified: {"btime"|"mtime"|"atime": {"offset", "basis"}}, or None (the MCP server's eval round r1205:
    find rows gave the offsets only as recorded)."""
    found = {}
    for key, recorded in zip(("btime", "mtime", "atime"), offsets or ()):
        if not recorded:
            continue
        kind = _mac_kind(row["path"], recorded, mac_volume)
        if kind == "entry":
            found[key] = {"offset": -recorded, "basis": "macOS wrote this entry and inverts the sign"}
        elif kind == "mirrored":
            found[key] = {"offset": -recorded, "basis": "inferred from the volume: macOS wrote on it and other "
                                                        "entries recorded this offset's mirror"}
    return found or None


def writers(normalised: dict) -> str | None:
    """One line saying which kind of writer set which of an exFAT entry's times, from normalised_offsets' bases (the
    MCP server's round r1219: btime and mtime as recorded beside atime inferred as macOS's, read only field by field).
    A verdict by the offsets' signs, an inference: macOS records the offset negated, other writers (Windows, Linux)
    as it is. None where no offset was recorded at all."""
    mac_entry = [k for k, v in normalised.items() if v["basis"].startswith("macOS wrote this entry")]
    mac_volume = [k for k, v in normalised.items() if v["basis"].startswith("inferred from the volume")]
    other = [k for k, v in normalised.items() if v["basis"].startswith("as recorded")]
    none = [k for k, v in normalised.items() if v["offset"] is None]
    parts = []
    if other:
        parts.append(f"{', '.join(other)} with the offset as recorded (a writer that does not invert it: Windows or "
                     f"Linux, or macOS where its inversion was not identified)")
    if mac_entry:
        parts.append(f"{', '.join(mac_entry)} by macOS (it wrote this entry)")
    if mac_volume:
        parts.append(f"{', '.join(mac_volume)} by macOS, inferred from the volume (its offset is the mirror of "
                     f"others')")
    if none:
        parts.append(f"{', '.join(none)} with no offset recorded")
    if len(none) == len(normalised):
        return None
    return "; ".join(parts) + ": by the recorded offsets' signs, an inference"


def normalised_offsets(offsets: list, writer: dict | None) -> dict:
    """Each exFAT time's writer offset (minutes east), normalised: writer_offsets' where macOS's inverted sign is
    identified, the recorded offset otherwise, None where none was recorded; each with its basis."""
    out = {}
    for key, recorded in zip(("btime", "mtime", "atime"), offsets or ()):
        if writer and key in writer:
            out[key] = writer[key]
        elif recorded is None:
            out[key] = {"offset": None, "basis": "no offset recorded"}
        else:
            out[key] = {"offset": recorded, "basis": "as recorded (macOS's inverted sign not identified for it)"}
    return out

def times(row, fs_type: str | None, zone: Zone | None, mac_volume: bool = False) -> dict:
    """Both clocks for each of an index row's times. `mac_volume`: macOS wrote entries on this (exFAT) volume."""
    offsets = {}
    if fs_type == "exfat":
        try:
            found = json.loads(row["ntfs"] or "{}").get("utc_offsets")
        except (ValueError, TypeError, IndexError, KeyError):
            found = None
        if found:
            offsets = dict(zip(("btime", "mtime", "atime"), found))
    out = {}
    for key in TIME_KEYS:
        try:
            value = row[key]
        except (IndexError, KeyError):
            continue
        if value is None:
            continue
        recorded = offsets.get(key) if fs_type == "exfat" else None
        wall = fs_type in WALL_CLOCK or (fs_type == "exfat" and key in offsets and recorded is None)
        mac = _mac_kind(row["path"], recorded, mac_volume) if fs_type == "exfat" and recorded is not None else None
        out[key] = pair(int(value), wall, zone, recorded, mac)
    _flag_before_created(row, fs_type, offsets, out)
    return out


# Times a copy sets to the moment of copying, so on a copy they never come before the created time (unlike the
# modified time, which a copy keeps): one earlier than it was carried over by a tool, set by hand, or a clock changed.
BEFORE_CREATED = {"atime": "accessed", "ctime": "changed (metadata)"}
DAY_NS = 86_400 * 1_000_000_000


def _writer_of(time: dict) -> str:
    """Which kind of writer set an exFAT time, from its basis (pair's words): macOS where its inverted offset is
    identified, another writer otherwise (an inference by the offset's sign, as writers says)."""
    basis = str((time or {}).get("basis") or "")
    if "macOS" in basis and ("inverts" in basis or "inverted" in basis):
        return "written by macOS" + (" (inferred from the volume)" if "inferred from the volume" in basis else "")
    return "written by a writer that keeps the offset's sign (Windows, Linux)"


def _flag_before_created(row, fs_type, offsets: dict, out: dict) -> None:
    """A "flag" on each time of BEFORE_CREATED earlier than the entry's created time."""
    if "btime" not in out:
        return
    created = int(row["btime"])
    for key, what in BEFORE_CREATED.items():
        if key not in out or out[key] is None:
            continue
        if fs_type == "exfat" and (offsets.get(key) is None) != (offsets.get("btime") is None):
            continue        # one with a UTC offset and one without: not on the same clock, so not compared
        # Compared at the access time's own resolution: FAT keeps a date, exFAT 2 seconds (its created time has
        # hundredths too, so an access in the same instant can read up to 2 s earlier: every macOS-written entry did)
        step = (DAY_NS if fs_type == "fat" else 2_000_000_000 if fs_type == "exfat" else 1) if key == "atime" else 1
        if int(row[key]) < created - created % step:
            out[key]["flag"] = (f"{what} before it was created: a copy sets this time, so it was carried over by a "
                                f"tool, set by hand, or a clock changed")
            # which writer set each, where they differ (the MCP server's round r1221: a Mac-written accessed time
            # flagged beside a Windows-written created time, with no word of the writers): the times compared are
            # UTC, which macOS keeps right though it inverts the offset, so the order holds across writers
            mine, theirs = _writer_of(out[key]), _writer_of(out["btime"])
            if mine != theirs:
                out[key]["flag"] += (f"; this time {mine}, the created time {theirs}: compared in UTC, which both "
                                     f"keep right, so the order holds across the two writers")

# -- where a volume's zone comes from ---------------------------------------------------------------

ZONES_FILE = "zones.json"


def examiner_zones(config) -> dict:
    """{disk: {volume label or "*": zone}} the examiner set (`cdexp zone`)."""
    from . import private

    try:
        found = json.loads(private.read_text(config / ZONES_FILE))
    except (OSError, ValueError):
        return {}
    return found if isinstance(found, dict) else {}


def set_examiner_zone(config, disk: str, label: str | None, zone: str | None) -> None:
    """Set (or with zone None, clear) the zone of `disk` (label None: all its volumes)."""
    if zone is not None:
        parse(zone, "check")
    from . import private

    with private.changing(config / ZONES_FILE) as found:
        key = private.setting_key(disk)
        earlier = found.pop(disk, None) if key != disk else None        # a URL was kept here as it was given, until 2027-01-02
        mine = found.setdefault(key, earlier if isinstance(earlier, dict) else {})
        if zone is None:
            mine.pop(label or "*", None)
            if not mine:
                found.pop(key, None)
        else:
            mine[label or "*"] = zone


def examiner_zone(config, disk: str, label: str) -> Zone | None:
    from . import private

    zones = examiner_zones(config)
    mine = zones.get(private.setting_key(disk)) or zones.get(disk) or {}
    text = mine.get(label) or mine.get("*")
    if not text:
        return None
    try:
        return parse(text, "set by the examiner" + ("" if label in mine else " for the whole disk"))
    except ZoneError:
        return None


ZONE_META = "zone_finding-2"    # the volume's own system zone, cached in its index's meta once found (-2: with
                                # its per-year rules, Dynamic DST; an index cached without them finds it again)


def system_finding(volume, disk, index) -> dict | None:
    """The zone the system on this volume was set to (a timezone.find finding, the system location first), cached in
    the index: reading hives costs a download on a remote disk."""
    try:
        cached = index.meta().get(ZONE_META)
    except Exception:
        cached = None
    if cached is not None:
        found = json.loads(cached)
        return found or None
    from . import timezone as tz

    try:
        findings = [f for f in tz.find(volume, disk, index) if not f.get("error")
                    and f.get("source") in ("Windows registry", "Unix zoneinfo", "iOS", "Android property")]
    except Exception:
        findings = []
    findings.sort(key=lambda f: f.get("location") != "system")
    chosen = None
    for finding in findings:
        if from_finding(finding, "") is not None:
            chosen = {k: finding.get(k) for k in ("source", "name", "artifact", "location", "standard_offset",
                                                  "daylight_offset", "rules", "dynamic")}
            break
    try:
        index.db.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (ZONE_META, json.dumps(chosen or {})))
        index.db.commit()
    except Exception:
        pass
    return chosen


def resolve(config, disk_name: str, label: str, volume, disk, index, others=()) -> Zone | None:
    """A volume's zone of record: the examiner's, its own system's, or (others: (label, volume, disk, index) of the
    same disk's other indexed volumes, opened lazily by a callable) another volume's system's. An index a callable
    opened is closed here once read; a tuple's belongs to its caller."""
    found = examiner_zone(config, disk_name, label)
    if found is not None:
        return found
    if index is not None:
        finding = system_finding(volume, disk, index)
        if finding:
            return from_finding(finding, f"the system on this volume: {finding.get('artifact')}")
    for other in others:
        try:
            other_label, other_volume, other_disk, other_index = other() if callable(other) else other
        except Exception:
            continue
        try:
            finding = system_finding(other_volume, other_disk, other_index)
        finally:
            if callable(other):     # opened for this: left open, it kept the index file locked on Windows
                other_index.db.close()
        if finding:
            return from_finding(finding, f"the system on volume {other_label} of this disk: {finding.get('artifact')}")
    return None
