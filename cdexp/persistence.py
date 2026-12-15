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

import math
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


MAX_FIELD_TEXT = 64 << 10      # characters one field is rendered to
MAX_FILE_TEXT = 8 << 20        # characters all the fields of one file are rendered to
MIN_FIELD_TEXT = 256           # characters every field is given even when the file's budget is spent
MAX_BTM_RECORDS = 10_000       # records of one store given (macOS writes a few hundred); more are counted in a note
MAX_LISTED = 1000              # program arguments, and items, of one record given; more are counted
CUT_URL = "[cut: its URL references join into more than 1 MiB of text]"
MAX_ARCHIVE_DEPTH = 64         # references followed one inside another (macOS's stores nest a handful deep)
CUT_DEEP = "[cut: nested deeper than 64 references]"
MAX_ARCHIVE_WORK = 2_000_000   # references followed resolving one archive (a store macOS wrote: some thousands)
MIN_RECORD_WORK = 2_000        # and each record is still given this many once that is spent
CUT_WORK = "[cut: the archive's references are past the bound followed]"
MAX_ARCHIVE_TEXT = 1 << 20     # characters of the strings one keyed archive's references are joined into
CUT = " [cut: more than {limit} characters; the rest is not shown]"


class Budget:
    """What rendering one file's fields may cost, in characters, counted across the whole file. A keyed archive's
    objects are shared, not copied, so a few hundred bytes can name a value whose text is millions of characters
    (each level of a nested array naming the level below twice): the text is counted before it is built. Every
    member after a list's or a dictionary's first costs at least its separator, so the characters bound the values
    visited too."""

    def __init__(self, text: int = MAX_FILE_TEXT):
        self.text, self.cut = text, 0



def _text(value, budget: Budget | None = None) -> str | None:
    """A value as text: a field's own, or a dictionary's or a list's members joined. At most MAX_FIELD_TEXT characters
    and no more than the file's budget allows; a text cut short ends with CUT, and the budget counts it."""
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    budget = budget if budget is not None else Budget()
    # never less than MIN_FIELD_TEXT: a store's earlier records cannot take a later record's fields away (the commit
    # security review of bbc8239c: records past a spent budget were not given at all, so one crafted record could
    # hide the ones after it)
    left = [min(MAX_FIELD_TEXT, max(budget.text, MIN_FIELD_TEXT))]
    parts: list = []

    class _Full(Exception):
        pass

    def put(text: str) -> None:
        if len(text) > left[0]:
            parts.append(text[:left[0]])
            left[0] = 0
            raise _Full()
        parts.append(text)
        left[0] -= len(text)

    def walk(v) -> None:
        if isinstance(v, dict):
            for i, (k, item) in enumerate(v.items()):
                put(("; " if i else "") + f"{k}=")
                walk(item)
        elif isinstance(v, list):
            for i, item in enumerate(v):
                if i:
                    put(", ")
                walk(item)
        elif v is None or v == "":
            put("None")
        elif isinstance(v, bool):
            put("true" if v else "false")
        elif isinstance(v, (bytes, bytearray)):
            put(str(bytes(v[:left[0] + 1])))        # no more of it converted than can be shown
        else:
            put(v if isinstance(v, str) else str(v))

    cut = False
    try:
        walk(value)
    except (_Full, RecursionError):
        cut = True
    text = "".join(parts)
    budget.text -= len(text)
    if cut:
        budget.cut += 1
        text += CUT.format(limit=MAX_FIELD_TEXT)
    return text


_render = _text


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


def unarchive(raw: bytes, cut: list | None = None, deep: list | None = None):
    """An NSKeyedArchiver plist's root object, its references resolved: dictionaries carry "$class"; arrays,
    dictionaries, dates (Cocoa seconds, as ("date", s)), UUIDs (text) and URLs (text) are made plain. Each object is
    resolved once; a reference back to an object being resolved is None."""
    archive = load_plist(raw)
    if not isinstance(archive, dict) or not isinstance(archive.get("$objects"), list) or \
            not isinstance(archive.get("$top"), dict):
        return None
    roots = list(archive["$top"].values())
    return _resolver(archive["$objects"], cut, deep, [MAX_ARCHIVE_WORK])(roots[0]) if roots else None


def _resolver(objects: list, cut: list | None, deep: list | None, work: list, spent: list | None = None,
              above: int = 0):
    """get(reference) for an archive's objects. `work` is [references still followed]: a caller resolving one
    record at a time tops it up between them. Past it a value is CUT_WORK (counted in `spent`); for a caller that
    gives no `deep` list, which reports no cuts, the archive is refused instead. `above`: the references already
    followed to reach what the caller resolves (a store's records lie two below its root), counted in the depth."""
    done, busy = {}, set()
    joined = [0]        # characters of the strings NS.base and NS.relative were joined into, in all
    after = [0]         # and of the ordinary-length ones still given once that allowance is spent

    by_depth: dict = {}  # (object, depth it was reached at) -> its value, where a depth cut lies below it
    touched = [0]       # depth cuts met so far, at first hand or through `by_depth`
    cut_seen: set = set()   # the objects cut for depth, each counted once
    unkept = [0]        # work cuts met so far: a value with one below it is kept for no later use at all

    def get(ref):
        if not isinstance(ref, plistlib.UID):
            return ref
        n = ref.data
        # Every reference followed counts, the ones answered from memory too: a wide array reached at each of 64
        # depths, a depth cut below it, cost 64 times its size (800 KB of archive: 5 s, measured after the security
        # review's second verification). Past the bound the value is cut and said so; it is not kept, so the same
        # object is resolved once there is work to do it with.
        work[0] -= 1
        if work[0] < 0:
            if deep is None:
                raise ValueError(f"more than {MAX_ARCHIVE_WORK} references to follow: not an archive macOS wrote "
                                 f"(crafted or damaged)")
            if spent is not None:
                spent.append(n)
            unkept[0] += 1
            return CUT_WORK
        if n in done:
            return done[n]
        if n in busy or not 0 <= n < len(objects):
            return None                     # a reference back to an object being resolved (a cycle), or to none
        depth = len(busy) + above
        if depth >= MAX_ARCHIVE_DEPTH:
            # A chain of references deeper than any store macOS writes: this value alone is cut, and said so, and
            # the objects around it are still resolved (the security review's verification of the first fix: a
            # field nested 1,000 deep raised RecursionError here, and the whole store, its other records with it,
            # was reported as not read).
            if deep is None:
                raise ValueError(f"nested deeper than {MAX_ARCHIVE_DEPTH} references: not an archive macOS "
                                 f"wrote (crafted or damaged)")     # a caller that does not report cuts: refused
            if n not in cut_seen:           # a set: `deep` is the caller's list, and looking each one up in a
                cut_seen.add(n)             # list made 40,000 cuts take seconds (the security review's second
                deep.append(n)              # verification: the time grew with the square of their number)
            touched[0] += 1
            return CUT_DEEP
        if (n, depth) in by_depth:
            touched[0] += 1
            return by_depth[n, depth]
        before, unkept_before = touched[0], unkept[0]
        busy.add(n)
        value = resolve(objects[n])
        busy.discard(n)
        if unkept[0] != unkept_before:
            pass                            # a work cut below: what it is depends on the work left, so not kept
        elif touched[0] == before:
            done[n] = value
        else:
            # A cut lies below: the value holds for this depth only. Kept for every way of reaching the object
            # it would let the first way decide what a shallower one sees, and a field cut for one record would be
            # cut for a record that reaches it well within the bound (the commit security review of be871cb7).
            by_depth[n, depth] = value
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
            if not isinstance(rel, str):
                return None
            base = base if isinstance(base, str) else ""
            # counted before the two are joined: a chain of URLs each based on the one before, and relative to
            # it too, doubles at every link
            if CUT_URL in (base, rel):
                return CUT_URL              # built on a URL that was cut: cut too, not joined to the marker
            joined[0] += len(base) + len(rel)
            if joined[0] > MAX_ARCHIVE_TEXT:
                # Once the archive's allowance is spent, a URL of ordinary length is still given, so the URLs
                # before it cannot take it away; but only within a second allowance of the same size, so these
                # cannot pile up without limit either. Past both, every URL is cut, and counted.
                size = len(base) + len(rel)
                if size > MIN_FIELD_TEXT or after[0] + size > MAX_ARCHIVE_TEXT:
                    if cut is not None:
                        cut.append(1)
                    return CUT_URL
                after[0] += size
            return base + rel
        if "NS.string" in obj:
            return get(obj["NS.string"])
        out = {k: get(v) for k, v in obj.items() if k != "$class"}
        out["$class"] = name
        return out

    return get


def cocoa_ns(value) -> int | None:
    if isinstance(value, tuple) and value[:1] == ("date",):
        value = value[1]
    # finite and within datetime's years: a crafted NaN or infinity raised and lost the whole store (D-421)
    if isinstance(value, (int, float)) and not isinstance(value, bool) and value and math.isfinite(value) \
            and abs(value) < 3e11:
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
    tail = uuid[len(WELL_KNOWN):]
    # hex only: a crafted file name (...AAAAZZZZZZZZ.btm) raised out of int() and ended the whole analysis (D-421)
    if uuid.startswith(WELL_KNOWN) and len(tail) == 8 and all(c in "0123456789ABCDEF" for c in tail):
        n = int(tail, 16)
        return n - (1 << 32) if n >= 1 << 31 else n
    return None


def store_uuid(name: str) -> str | None:
    parts = name.rsplit(".", 1)[0].split("-", 2)
    return parts[2].upper() if len(parts) == 3 else None


def _items(value, text, budget: Budget) -> list[str]:
    """A record's items: the texts among them, each against the file's budget. Unlike a record's own fields, a list's
    members get no minimum once the budget is spent: a store can name one long list from every record, and a minimum
    for each member of each would have no bound of its own (the commit security review of 67c24637). Members not
    given, and members that are not text, are counted in the list's last members."""
    members = value if isinstance(value, list) else []
    listed = [i for i in members if isinstance(i, str)]
    out = []
    for n, item in enumerate(listed):
        if n >= MAX_LISTED or budget.text <= 0:
            out.append(f"[and {len(listed) - n} more]")
            break
        rendered = text(item)
        if rendered:
            out.append(rendered)
    if len(members) > len(listed):
        out.append(f"[and {len(members) - len(listed)} that are not text]")
    return out


def _arguments(args: list, text, budget: Budget) -> str:
    """A record's program arguments as one command line, every member in its place. A text member is quoted as a
    shell would need it. A member that is not text (a number, data, an array) is given as <kind:'its text'>, its text quoted, outside
    any quoting: a text member holding the same characters is quoted, so the two cannot be taken for each other (the
    commit security review of 4a8fcfdb). Each member costs the budget at least its separator."""
    out = []
    for n, item in enumerate(args):
        if n >= MAX_LISTED or budget.text <= 0:
            out.append(f"<and {len(args) - n} more>")
            break
        budget.text -= 3                    # an empty argument is shown too, as '', and counts
        if isinstance(item, str):
            out.append(shlex.quote(text(item) or ""))
        else:
            kind = "none" if item is None else "array" if isinstance(item, list) else "dictionary" \
                if isinstance(item, dict) else type(item).__name__
            # its text quoted, so nothing inside it can end the marker or pass for a neighbour's (the commit
            # security review of 05f1459d)
            out.append(f"<{kind}:{shlex.quote(text(item) or '')}>" if item is not None else "<none>")
    return " ".join(out)


def btm_records(raw: bytes, notes: list | None = None) -> list[dict]:
    """The ItemRecords of a BTMUserStore archive, each with its fields as archived (dates as ns since 1970). The
    fields' text is rendered within one Budget for the file: a field past it is cut and says so, and `notes` (when a
    list) is told. Every record is given, with its numbers and dates whole and at least MIN_FIELD_TEXT characters of
    each of its own text fields, whatever the records before it hold; only past MAX_BTM_RECORDS are records counted,
    not given. So a store's text is bounded: MAX_FILE_TEXT, and at most MAX_BTM_RECORDS records' minimums past it
    (11 text fields each)."""
    cut_urls: list = []
    cut_deep: list = []
    cut_work: list = []
    archive = load_plist(raw)
    objects = archive.get("$objects") if isinstance(archive, dict) else None
    top = list(archive["$top"].values()) if isinstance(archive, dict) and isinstance(archive.get("$top"), dict) else []
    root = objects[top[0].data] if isinstance(objects, list) and top and isinstance(top[0], plistlib.UID) and \
        0 <= top[0].data < len(objects) else None
    listed = root.get("records") if isinstance(root, dict) else None
    holder = objects[listed.data] if isinstance(listed, plistlib.UID) and 0 <= listed.data < len(objects) else None
    members = holder.get("NS.objects") if isinstance(holder, dict) and "NS.keys" not in holder else None
    if not isinstance(members, list):
        raise ValueError("not a background items store (no BTMUserStore records)")
    work = [MAX_ARCHIVE_WORK]
    get = _resolver(objects, cut_urls, cut_deep, work, cut_work, above=2)
    out = []
    budget = Budget()

    def _text(value):                       # every field of this file against the one budget
        return _render(value, budget)

    seen: set = set()       # records already given: an archive can name one record any number of times
    repeats = left_out = 0
    not_records = 0
    for member in members:
        if not isinstance(member, plistlib.UID):
            not_records += 1    # macOS archives a record by reference: a member written in place is not one
            continue
        key = member.data
        if key in seen:
            repeats += 1    # the same record again: counted, so padding with one record hides no other
            continue
        if len(seen) >= MAX_BTM_RECORDS:
            left_out += 1
            continue
        # Counted before it is resolved, whatever it turns out to be: the minimum of work below is handed out to
        # MAX_BTM_RECORDS members at most (the commit security review: members that were no records were never
        # counted, so the minimum had no bound).
        seen.add(key)
        # Each record is resolved by itself, with at least MIN_RECORD_WORK references to follow whatever the
        # records before it used: one record cannot use up what the next needs to be shown at all.
        work[0] = max(work[0], MIN_RECORD_WORK)
        r = get(member)
        if not isinstance(r, dict):
            not_records += 1
            continue
        url = _text(r.get("url")) if isinstance(r.get("url"), str) else None
        # a file URL is percent-encoded: /Applications/My%20App.app is "My App.app", which was then reported gone
        # (the engineering review's D-421)
        path = __import__("urllib.parse").parse.unquote(url[len("file://"):]) if url and url.startswith("file://") \
            else None
        args = r.get("programArguments")
        out.append({
            "identifier": _text(r.get("identifier")), "name": _text(r.get("name")),
            "type": r.get("type"), "flags": r.get("flags"), "disposition": r.get("disposition"),
            "developer": _text(r.get("developerName")), "team_id": _text(r.get("teamIdentifier")),
            "bundle_id": _text(r.get("bundleIdentifier")), "container": _text(r.get("container")),
            "url": url, "path": path.rstrip("/") if path and path != "/" else path,
            "executable": _text(r.get("executablePath")),
            "arguments": _arguments(args, _text, budget) if isinstance(args, list) and args else None,
            "requirement": _text(r.get("designatedRequirement")),
            "last_used": cocoa_ns(r.get("lastUseDate")), "modified": cocoa_ns(r.get("modificationDate")),
            "executable_modified": cocoa_ns(r.get("executableModificationDate")),
            "generation": r.get("generation") if isinstance(r.get("generation"), int) else None,
            # each item against the budget, as every other field (the commit security review of 0185255d: items,
            # url and path were given outside it, and a record without text cost nothing)
            "items": _items(r.get("items"), _text, budget), "uuid": _text(r.get("uuid"))})
    if not_records and notes is not None:
        notes.append(f"{not_records} member(s) of the store's records are not records (not a dictionary, or not "
                     f"archived by reference): not given")
    if repeats and notes is not None:
        notes.append(f"{repeats} record(s) are one already given, named again by the store: each is given once")
    if left_out and notes is not None:
        notes.append(f"{left_out} more different record(s) NOT GIVEN: only the first {MAX_BTM_RECORDS} of a store "
                     f"are, and macOS writes a few hundred. Take this store as crafted or damaged, and read it with "
                     f"another tool as well")
    if cut_work and notes is not None:
        notes.append(f"{len(cut_work)} value(s) cut: the store has more than {MAX_ARCHIVE_WORK} references to "
                     f"follow, which no store macOS wrote has (crafted or damaged); each record is still given, "
                     f"with at least {MIN_RECORD_WORK} of its own")
    if cut_deep and notes is not None:
        notes.append(f"{len(cut_deep)} value(s) cut: nested deeper than {MAX_ARCHIVE_DEPTH} references, which no "
                     f"store macOS wrote is (crafted or damaged); the fields and records around them are given")
    if cut_urls and notes is not None:
        notes.append(f"{len(cut_urls)} URL(s) not given: the store's URL references join into more than "
                     f"{MAX_ARCHIVE_TEXT} characters (crafted or damaged); the records' other fields are")
    if budget.cut and notes is not None:
        notes.append(f"{budget.cut} field(s) cut: each is given to {MAX_FIELD_TEXT} characters at most, and the "
                     f"file's fields to {MAX_FILE_TEXT} in all (a crafted or damaged store names the same values "
                     f"many times over)")
    return out


def btm_enablement(raw: bytes) -> dict[str, bool]:
    """A BTMUserStore's userSettings.enablementStatus: {subsystem: bool}. On macOS 27.2.1 only uid -2's store had one,
    {"BTMSubsystemCron": True}: the switch Apple's cron and atrun ask BTM about (BTMGlobalDataUID; research log
    103). Empty when the store has none."""
    store = unarchive(raw, deep=[])     # a setting cut for depth is no setting; btm_records notes the cuts
    settings = store.get("userSettings") if isinstance(store, dict) else None
    status = settings.get("enablementStatus") if isinstance(settings, dict) else None
    return {k[:100]: v for k, v in list(status.items())[:100] if isinstance(k, str) and isinstance(v, bool)} \
        if isinstance(status, dict) else {}


def login_hooks(raw: bytes) -> dict[str, str]:
    p = load_plist(raw)
    if not isinstance(p, dict):
        return {}
    return {k: str(p[k]) for k in ("LoginHook", "LogoutHook") if isinstance(p.get(k), str) and p[k]}
