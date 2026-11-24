"""macOS persistence: what starts by itself, and what macOS recorded about it.

- launchd jobs: the property lists in /Library/LaunchDaemons, /Library/LaunchAgents, each user's
  ~/Library/LaunchAgents and (Apple's, on the system volume) /System/Library/LaunchDaemons and LaunchAgents: the
  label, the program and its arguments, when it runs (RunAtLoad, KeepAlive, StartInterval, StartCalendarInterval,
  WatchPaths, QueueDirectories, StartOnMount), and the Disabled key.
- launchd's overrides, /private/var/db/com.apple.xpc.launchd/disabled.plist for the system domain and
  disabled.UID.plist for a user's: label -> true (disabled) or false (enabled), as `launchctl disable` and
  `launchctl enable` wrote them on a macOS 27.0.1 VM, and as `launchctl print-disabled` listed them.
- Background Task Management (macOS 13 and later), /private/var/db/com.apple.backgroundtaskmanagement/
  BackgroundItems-vN-UUID.btm: a keyed archive (BTMUserStore) per account, named by its GeneratedUID (uid 0 and -2,
  the system's daemons, by FFFFEEEE-DDDD-CCCC-BBBB-AAAA and the uid in hex). Each ItemRecord is a login item, app,
  launchd job or the developer they are grouped under, with the disposition the user sees in Login Items &
  Extensions (enabled, allowed, notified), the plist or app URL, the executable, its code requirement, team ID and
  when it was last used. Read against `sfltool dumpbtm` on the VM: lastUseDate is the "Last Use" it prints,
  modificationDate the plist's modification time, executableModificationDate the program's.
- The login hook and logout hook in root's com.apple.loginwindow preferences.

Item types, flags and disposition bits are named only where `sfltool dumpbtm` on the VM named them; others are given
as numbers. Apple's names for the rest (user item, login item, spotlight, quicklook, ...; managed, curated, ...;
hidden, alerted) are in its BackgroundTaskManagement framework, without their values.
"""

from __future__ import annotations

import plistlib
import shlex

from . import plists

COCOA_EPOCH = 978_307_200
MAX_PLIST = 1 << 20
MAX_BTM = 16 << 20
BTM_FOLDER = "/private/var/db/com.apple.backgroundtaskmanagement"
OVERRIDES = "/private/var/db/com.apple.xpc.launchd"
LOGIN_HOOKS = "/private/var/root/Library/Preferences/com.apple.loginwindow.plist"
FOLDERS = [("/Library/LaunchDaemons", "launch daemon", "system"),
           ("/Library/LaunchAgents", "launch agent", "all users"),
           ("/System/Library/LaunchDaemons", "launch daemon", "Apple"),
           ("/System/Library/LaunchAgents", "launch agent", "Apple")]
WELL_KNOWN = "FFFFEEEE-DDDD-CCCC-BBBB-AAAA"

TYPES = {0x2: "app", 0x8: "agent", 0x10: "daemon", 0x20: "developer"}
LEGACY_TYPE = 0x10000
FLAGS = {0x1: "legacy", 0x40: "sandboxed"}
DISPOSITION = [(0x1, "enabled", "disabled"), (0x2, "allowed", "disallowed"), (0x8, "notified", "not notified")]
SCHEDULE_KEYS = ("StartInterval", "StartCalendarInterval", "WatchPaths", "QueueDirectories", "StartOnMount")


def load_plist(raw: bytes):
    try:
        return plists.loads(raw)
    except Exception:
        return None


def _text(value) -> str | None:
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list)):
        return "; ".join(f"{k}={_text(v)}" for k, v in value.items()) if isinstance(value, dict) \
            else ", ".join(str(_text(v)) for v in value)
    return str(value)


def job(raw: bytes) -> dict | None:
    """A launchd property list's {label, program, run_at_load, keep_alive, schedule, disabled_key, user_name};
    None where it is not a dictionary."""
    p = load_plist(raw)
    if not isinstance(p, dict):
        return None
    args = p.get("ProgramArguments")
    args = [str(a) for a in args] if isinstance(args, list) else []
    program = p.get("Program") or p.get("BundleProgram")
    if program and (not args or args[0] != program):
        command = shlex.join([str(program)] + args[1:]) if args else shlex.quote(str(program))
    else:
        command = shlex.join(args) if args else None
    keep = p.get("KeepAlive")
    schedule = "; ".join(f"{k}: {_text(p[k])}" for k in SCHEDULE_KEYS if k in p) or None
    disabled = p.get("Disabled")
    return {"label": _text(p.get("Label")), "program": command,
            "run_at_load": p.get("RunAtLoad") if isinstance(p.get("RunAtLoad"), bool) else None,
            "keep_alive": keep if isinstance(keep, bool) or keep is None else _text(keep),
            "schedule": schedule, "disabled_key": disabled if isinstance(disabled, bool) else None,
            "user_name": _text(p.get("UserName"))}


def overrides(raw: bytes) -> dict[str, bool]:
    """launchd's disabled.plist or disabled.UID.plist: {label: True (disabled) or False (enabled)}."""
    p = load_plist(raw)
    return {k: v for k, v in p.items() if isinstance(k, str) and isinstance(v, bool)} if isinstance(p, dict) else {}


def unarchive(raw: bytes):
    """An NSKeyedArchiver plist's root object, its references resolved: dictionaries carry "$class"; arrays,
    dictionaries, dates (Cocoa seconds, as ("date", s)), UUIDs (text) and URLs (text) are made plain. Each object is
    resolved once; a reference back to an object being resolved is None."""
    archive = load_plist(raw)
    if not isinstance(archive, dict) or not isinstance(archive.get("$objects"), list) or \
            not isinstance(archive.get("$top"), dict):
        return None
    objects, done, busy = archive["$objects"], {}, set()

    def get(ref):
        if not isinstance(ref, plistlib.UID):
            return ref
        n = ref.data
        if n in done:
            return done[n]
        if n in busy or not 0 <= n < len(objects):
            return None
        busy.add(n)
        value = resolve(objects[n])
        busy.discard(n)
        done[n] = value
        return value

    def resolve(obj):
        if obj == "$null":
            return None
        if not isinstance(obj, dict):
            return obj
        cls = get(obj.get("$class"))
        name = cls.get("$classname") if isinstance(cls, dict) else None
        if "NS.keys" in obj and "NS.objects" in obj:
            return {get(k): get(v) for k, v in zip(obj["NS.keys"], obj["NS.objects"]) if isinstance(get(k), str)}
        if "NS.objects" in obj:
            return [get(v) for v in obj["NS.objects"]]
        if "NS.time" in obj:
            return ("date", obj["NS.time"])
        if "NS.uuidbytes" in obj and isinstance(obj["NS.uuidbytes"], bytes) and len(obj["NS.uuidbytes"]) == 16:
            b = obj["NS.uuidbytes"].hex().upper()
            return f"{b[:8]}-{b[8:12]}-{b[12:16]}-{b[16:20]}-{b[20:]}"
        if "NS.relative" in obj:
            rel, base = get(obj["NS.relative"]), get(obj.get("NS.base"))
            return f"{base or ''}{rel or ''}" if isinstance(rel, str) else None
        if "NS.string" in obj:
            return get(obj["NS.string"])
        out = {k: get(v) for k, v in obj.items() if k != "$class"}
        out["$class"] = name
        return out

    roots = list(archive["$top"].values())
    return get(roots[0]) if roots else None


def cocoa_ns(value) -> int | None:
    if isinstance(value, tuple) and value[:1] == ("date",):
        value = value[1]
    if isinstance(value, (int, float)) and not isinstance(value, bool) and value:
        return round((value + COCOA_EPOCH) * 1_000_000) * 1000
    return None


def type_name(value) -> str | None:
    if not isinstance(value, int):
        return None
    base = value & ~LEGACY_TYPE
    name = TYPES.get(base, f"type 0x{base:x}")
    return f"legacy {name}" if value & LEGACY_TYPE else name


def flag_names(value) -> str | None:
    if not isinstance(value, int) or not value:
        return None
    names = [name for bit, name in FLAGS.items() if value & bit]
    rest = value & ~sum(FLAGS)
    return ", ".join(names + ([f"0x{rest:x}"] if rest else []))


def disposition(value) -> str | None:
    if not isinstance(value, int):
        return None
    names = [on if value & bit else off for bit, on, off in DISPOSITION]
    rest = value & ~sum(bit for bit, _, _ in DISPOSITION)
    return ", ".join(names + ([f"0x{rest:x}"] if rest else []))


def store_uid(name: str) -> int | None:
    """The uid a BackgroundItems-vN-UUID.btm file names by Apple's well-known UUID form (uid 0, -2), else None."""
    uuid = name.rsplit(".", 1)[0].split("-", 2)[-1].upper()
    if uuid.startswith(WELL_KNOWN) and len(uuid) == len(WELL_KNOWN) + 8:
        n = int(uuid[len(WELL_KNOWN):], 16)
        return n - (1 << 32) if n >= 1 << 31 else n
    return None


def store_uuid(name: str) -> str | None:
    parts = name.rsplit(".", 1)[0].split("-", 2)
    return parts[2].upper() if len(parts) == 3 else None


def btm_records(raw: bytes) -> list[dict]:
    """The ItemRecords of a BTMUserStore archive, each with its fields as archived (dates as ns since 1970)."""
    store = unarchive(raw)
    if not isinstance(store, dict) or not isinstance(store.get("records"), list):
        raise ValueError("not a background items store (no BTMUserStore records)")
    out = []
    for r in store["records"]:
        if not isinstance(r, dict):
            continue
        url = r.get("url") if isinstance(r.get("url"), str) else None
        path = url[len("file://"):] if url and url.startswith("file://") else None
        args = r.get("programArguments")
        out.append({
            "identifier": _text(r.get("identifier")), "name": _text(r.get("name")),
            "type": r.get("type"), "flags": r.get("flags"), "disposition": r.get("disposition"),
            "developer": _text(r.get("developerName")), "team_id": _text(r.get("teamIdentifier")),
            "bundle_id": _text(r.get("bundleIdentifier")), "container": _text(r.get("container")),
            "url": url, "path": path.rstrip("/") if path and path != "/" else path,
            "executable": _text(r.get("executablePath")),
            "arguments": shlex.join(str(a) for a in args) if isinstance(args, list) and args else None,
            "requirement": _text(r.get("designatedRequirement")),
            "last_used": cocoa_ns(r.get("lastUseDate")), "modified": cocoa_ns(r.get("modificationDate")),
            "executable_modified": cocoa_ns(r.get("executableModificationDate")),
            "generation": r.get("generation") if isinstance(r.get("generation"), int) else None,
            "items": [str(i) for i in r.get("items") or [] if isinstance(i, str)], "uuid": _text(r.get("uuid"))})
    return out


def btm_enablement(raw: bytes) -> dict[str, bool]:
    """A BTMUserStore's userSettings.enablementStatus: {subsystem: bool}. On macOS 27.2.1 only uid -2's store had one,
    {"BTMSubsystemCron": True}: the switch Apple's cron and atrun ask BTM about (BTMGlobalDataUID; research log
    103). Empty when the store has none."""
    store = unarchive(raw)
    settings = store.get("userSettings") if isinstance(store, dict) else None
    status = settings.get("enablementStatus") if isinstance(settings, dict) else None
    return {k[:100]: v for k, v in list(status.items())[:100] if isinstance(k, str) and isinstance(v, bool)} \
        if isinstance(status, dict) else {}


def login_hooks(raw: bytes) -> dict[str, str]:
    p = load_plist(raw)
    if not isinstance(p, dict):
        return {}
    return {k: str(p[k]) for k in ("LoginHook", "LogoutHook") if isinstance(p.get(k), str) and p[k]}
