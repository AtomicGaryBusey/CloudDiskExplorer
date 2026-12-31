"""macOS quarantine: where downloaded files came from. Three records of a download, joined here:

- the file's com.apple.quarantine extended attribute: "FLAGS;TIME;AGENT;EVENT", flags in hex, the time in hex Unix
  seconds, the app that wrote the file, and the UUID of the user's quarantine event (empty for files a sandboxed app
  wrote, which macOS marks too: 4,822 of the 4,824 marked files of a macOS 27.0.1 VM, flags 0086, 0087, 0082 or
  0081 and no event; its two downloads, 0083);
- the file's com.apple.metadata:kMDItemWhereFroms (a binary plist array: the download's URL, and the page it was on)
  and kMDItemDownloadedDate (an array of one date);
- the user's ~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2 (SQLite, table LSQuarantineEvent):
  the event's UUID, time (Cocoa seconds), agent, data and origin URLs, sender (mail), type and origin title. An event
  stays after its file is deleted or moved, so events no file names are listed as well.

On the VM, Safari's two downloads matched their events by UUID, the attribute's time equal to the event's, and their
URLs were only in kMDItemWhereFroms (Safari left the event's URL columns empty).

LSQuarantineTypeNumber is named in the order of Apple's LSQuarantine.h type constants (web download, other download,
mail attachment, message attachment, calendar attachment, other attachment); 0 seen for Safari's.
"""

from __future__ import annotations

from datetime import datetime, timezone

from . import plists

ATTRIBUTE = "com.apple.quarantine"
WHERE_FROMS = "com.apple.metadata:kMDItemWhereFroms"
DOWNLOADED = "com.apple.metadata:kMDItemDownloadedDate"
EVENTS_DB = "/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2"
COCOA_EPOCH = 978_307_200
MAX_ATTRIBUTE = 1 << 16
TYPES = {0: "web download", 1: "other download", 2: "mail attachment", 3: "message attachment",
         4: "calendar attachment", 5: "other attachment"}


def parse_attribute(raw: bytes) -> dict | None:
    """{flags, time (ns), agent, event} of a com.apple.quarantine value; None where it is not one."""
    try:
        text = raw.decode("utf-8").rstrip("\0")
    except UnicodeDecodeError:
        return None
    parts = text.removeprefix("q/").split(";")          # "q/": as the ._ files in macOS's own ZIP and tar archives have it
    if len(parts) < 2 or max(map(len, parts[:2])) > 16:         # (8 digits at most are written)
        return None
    try:
        flags = int(parts[0], 16)
        seconds = int(parts[1], 16) if parts[1] else 0
    except ValueError:
        return None
    return {"flags": flags, "time": seconds * 1_000_000_000 if seconds else None,
            "agent": parts[2] if len(parts) > 2 and parts[2] else None,
            "event": parts[3].upper() if len(parts) > 3 and parts[3] else None}


def _plist(raw: bytes):
    try:
        return plists.loads(raw)
    except Exception:
        return None


def where_froms(raw: bytes) -> list[str]:
    value = _plist(raw)
    out, room = [], MAX_ATTRIBUTE           # one string can be named many times over: what they are together is bounded too
    for v in value if isinstance(value, list) else ():
        if isinstance(v, str):
            room -= len(v) + 1
            if room < 0:
                out.append(f"(more than {MAX_ATTRIBUTE} characters: the rest is not given)")
                break
            out.append(v)
    return out


def downloaded(raw: bytes) -> int | None:
    """kMDItemDownloadedDate's first date, in ns since 1970."""
    value = _plist(raw)
    first = value[0] if isinstance(value, list) and value else value
    if not isinstance(first, datetime):
        return None
    return round(first.replace(tzinfo=timezone.utc).timestamp() * 1_000_000) * 1000


def events(db, notes: list) -> dict[str, dict]:
    """{UUID (upper case): event} of a QuarantineEventsV2 database (browsers.open_database)."""
    from .browsers import _rows

    found = {}
    for r in _rows(db, "LSQuarantineEvent", notes, (
            "LSQuarantineEventIdentifier", "LSQuarantineTimeStamp", "LSQuarantineTypeNumber", "LSQuarantineAgentBundleIdentifier", "LSQuarantineAgentName",
            "LSQuarantineDataURLString", "LSQuarantineOriginURLString", "LSQuarantineOriginTitle", "LSQuarantineSenderName", "LSQuarantineSenderAddress")):
        uuid = r.get("LSQuarantineEventIdentifier")
        if not isinstance(uuid, str):
            continue
        stamp = r.get("LSQuarantineTimeStamp")
        kind = r.get("LSQuarantineTypeNumber")
        found[uuid.upper()] = {
            # a finite time within datetime's years only: an infinite REAL raised and lost the database's every event
            # (the engineering review's D-423)
            "event_time": round((stamp + COCOA_EPOCH) * 1_000_000) * 1000
            if isinstance(stamp, (int, float)) and not isinstance(stamp, bool) and abs(stamp) < 3e11 else None,
            "event_agent": r.get("LSQuarantineAgentBundleIdentifier") or r.get("LSQuarantineAgentName"),
            "data_url": r.get("LSQuarantineDataURLString") or None,
            "origin_url": r.get("LSQuarantineOriginURLString") or None,
            "origin_title": r.get("LSQuarantineOriginTitle") or None,
            "sender": " ".join(filter(None, [r.get("LSQuarantineSenderName"),
                                             f"<{r['LSQuarantineSenderAddress']}>"
                                             if r.get("LSQuarantineSenderAddress") else None])) or None,
            "type": TYPES.get(kind, kind)}
    return found


def user_of(path: str) -> str | None:
    parts = path.removeprefix("/System/Volumes/Data").split("/")
    return parts[2] if len(parts) > 2 and parts[1] == "Users" and parts[2] else None
