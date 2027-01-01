"""macOS analyses, moved from ops.py with no change of behaviour (the owner's lifecycle choice of 2026-12-19: ops.py split into a module per analysis, a group at a time): unified logs, quarantine, Biome, Spotlight, .DS_Store, FSEvents and TCC. ops re-exports their names."""

from __future__ import annotations

from .. import cli
from .. import norows
from ..account import NOT_READ, named as named_first
from ..norows import Looked
from ..unread import failed_because, unanswered
from collections import Counter
import json
import re
import uuid
from .. import ops as _ops
from ..ops import (BIOME_COLUMNS, DS_STORE_COLUMNS, DS_STORE_RECORD_COLUMNS, FSEVENTS_COLUMNS, QUARANTINE_COLUMNS, Result, SPOTLIGHT_COLUMNS, TCC_COLUMNS, UNIFIED_LOG_COLUMNS, UNIFIED_LOG_FOLDERS, _VOLUME_STORE, _ns_text, _simple_result)


def run_unified_log(session, opts, log) -> Result:
    """macOS unified logs (unifiedlog.py): every event of the tracev3 files of /private/var/db/diagnostics (with the
    volume's /private/var/db/uuidtext) or of a .logarchive folder, as log show prints them, filtered as read."""
    import re

    from .. import files, unifiedlog

    index = session.index
    after, before = cli._when(getattr(opts, "after", None)), cli._when(getattr(opts, "before", None))
    pattern = session.matcher(re.compile(opts.grep, re.IGNORECASE)) if getattr(opts, "grep", None) else None
    process_like = (getattr(opts, "process", None) or "").lower() or None
    subsystem = getattr(opts, "subsystem", None)
    kinds = set(getattr(opts, "kinds", None) or [])
    levels = {v.lower() for v in getattr(opts, "levels", None) or []}
    root = (getattr(opts, "path", None) or "/private/var/db/diagnostics").rstrip("/") or "/"

    def entry(path):
        return next((r for r in index.lookup_all(path, case_insensitive=session.case_insensitive)
                     if not r["deleted"]), None)

    def read(row, limit=128 << 20) -> bytes:
        if (row["size"] or 0) > limit:
            raise ValueError(f"{row['size']} bytes, larger than {limit}")
        return b"".join(files.stream(session.volume, session.disk, row))

    found = entry(root)
    if found is None or found["kind"] != "dir":
        why = cli.unread_note(session.index, root)
        raise SystemExit(f"not found: {cli._printable(root)} ({cli._printable(why)})" if why else
                         f"not found: {cli._printable(root)} (macOS keeps its logs in /private/var/db/diagnostics: "
                         "open the Data volume, or macOS as it boots; a .logarchive folder works too)")
    archive = root.endswith(".logarchive")
    strings_root = root if archive else "/private/var/db/uuidtext"

    not_given: list[str] = []       # files of message texts that the disk's source did not give

    def strings_read(rel):
        row = entry(f"{strings_root}/{rel}")
        try:
            return read(row, 256 << 20) if row is not None and row["kind"] == "file" else None
        except Exception as exc:
            if unanswered(exc):
                not_given.append(cli._printable(row["path"]))
            return None

    strings = unifiedlog.Strings(strings_read)
    boots: dict = {}
    notes: list = []
    trouble: list = []          # what may hide an event that was asked for
    timesync = entry(root + "/timesync")
    if timesync is not None:
        for row in index.walk(timesync["path"]):
            if row["kind"] == "file" and not row["deleted"] and row["name"].endswith(".timesync"):
                try:
                    unifiedlog.read_timesync(read(row, 64 << 20), boots)
                except Exception as exc:
                    notes.append(f"{cli._printable(row['path'])}: {cli._printable(failed_because(exc))}")
                    trouble.append(notes[-1])
    else:
        notes.append("no timesync folder: times cannot be given")
    tracev3 = []
    for folder in UNIFIED_LOG_FOLDERS:
        found_folder = entry(f"{root}/{folder}")
        if found_folder is not None and found_folder["kind"] == "dir":
            tracev3 += sorted((r for r in index.walk(found_folder["path"]) if r["kind"] == "file" and not r["deleted"]
                               and r["name"].endswith(".tracev3")), key=lambda r: r["path"])
    live = entry(root + "/logdata.LiveData.tracev3")
    if live is not None:
        tracev3.append(live)
    log(f"reading {len(tracev3)} tracev3 file(s), {len(boots)} boot(s) in timesync")
    if getattr(opts, "fast", False) and (after is not None or before is not None):
        notes.append("--fast: parts of the logs were skipped by the times their catalogs give, which can be edited; "
                     "each file's note says how many. Without --fast every event is read and filtered by its own time")

    def rows(result):
        counts: Counter = Counter()
        no_time = [0]
        for row in tracev3:
            told: list = []
            try:
                data = read(row)
                window = (after, before) if getattr(opts, "fast", False) and (after is not None or
                                                                              before is not None) else None
                for e in unifiedlog.events(data, boots, strings, told, window=window):
                    counts["events"] += 1
                    # one with no time is told apart from one outside the window: it may be in it
                    untimed = e["time"] is None and (after is not None or before is not None)
                    if not untimed and (after is not None and e["time"] < after or before is not None and e["time"] >= before):
                        continue
                    if kinds and e["kind"] not in kinds or levels and (e["level"] or "").lower() not in levels:
                        continue
                    if process_like and process_like not in (e["process"] or "").lower():
                        continue
                    if subsystem and not (e["subsystem"] or "").startswith(subsystem):
                        continue
                    if pattern and not pattern.search(e["message"] or ""):
                        continue
                    if untimed:
                        no_time[0] += 1
                        continue
                    counts["shown"] += 1
                    counts[e["kind"]] += 1
                    yield {**{c: e.get(c) for c in UNIFIED_LOG_COLUMNS}, "time": _ns_text(e["time"]),
                           "file": row["path"]}
            except Exception as exc:
                told.append(f"not read: {failed_because(exc)}")
            told = [f"{cli._printable(row['path'])}: {cli._printable(t)}" for t in told]
            notes.extend(told)
            trouble.extend(told)
        result.summary.update(files=len(tracev3), **counts)
        result.notes.append("times are UTC (from the boot's timesync records); rows are in each file's order, files "
                            "Persist, Special, Signpost, HighVolume, then the live one: not merged by time as log "
                            "show does; a message is as log show prints it (its decoders as far as cdexp knows "
                            "them: a value no decoder covers is shown as its number)")
        if not_given:
            result.notes.append(f"{len(not_given)} uuidtext or dsc file(s) {NOT_READ}: those messages have no text here "
                                f"(format None), though the volume has it; {named_first(not_given)}")
        if len(strings.missing) > len(not_given):
            result.notes.append(f"{len(strings.missing) - len(not_given)} uuidtext or dsc file(s) not on the volume: those messages "
                                "have no text (format None)" + ("" if not_given else
                                                                f"; e.g. {', '.join(sorted(strings.missing)[:3])}"))
        result.notes.extend(notes)
        if no_time[0]:
            result.summary["without_time"] = no_time[0]
            trouble.append(f"{no_time[0]} event(s) otherwise as asked for have no time (no timesync record of their boot was read), so "
                           f"whether they are in the time window is not known: not shown. Without --after and --before they are")
            result.notes.append(trouble[-1])
        if pattern and strings.missing:
            trouble.append(f"{len(strings.missing)} file(s) of message texts not here or not read: --grep could not look in those "
                           f"messages")

    result = _simple_result("unified-log", UNIFIED_LOG_COLUMNS, rows)
    return norows.explained(session, result, lambda: [
        Looked("tracev3 file(s)", len(tracev3), trouble, passed=result.summary.get("events", 0), places=[root],
               asked="--grep, --after, --before, --process, --subsystem, --kind or --level")])


def _one_copy(rows) -> list:
    """Index rows less the copies a merged macOS view shows a second time: the Data volume appears both at its
    firmlinked folders and under /System/Volumes/Data, so a query by path found each file twice, and Biome, quarantine
    and TCC listed it twice (the engineering review's D-420). A copy is dropped only when it is provably the same
    entry: its ref carries the merged view's MOUNT_TAG and a row at the path without /System/Volumes/Data carries
    DATA_TAG on the same inode. By path alone, a file on the system volume and a different one on the Data volume
    (outside the firmlinks) would have hidden each other (our commit security review)."""
    from ..apple import DATA_TAG, MOUNT_TAG

    rows = list(rows)
    prefix = "/System/Volumes/Data/"
    shown = {(r["path"], r["ref"]) for r in rows if isinstance(r["ref"], int)}

    def twin(r):
        ref = r["ref"]
        return isinstance(ref, int) and ref & MOUNT_TAG and not ref & DATA_TAG and r["path"].startswith(prefix) \
            and (r["path"][len(prefix) - 1:], ref & ~MOUNT_TAG | DATA_TAG) in shown
    return [r for r in rows if not twin(r)]


def run_quarantine(session, opts, log) -> Result:
    """macOS quarantine (quarantine.py): each downloaded file's com.apple.quarantine and where-from attributes, joined
    to its user's quarantine event; events no file names (deleted or moved); with `all`, every marked file."""
    from .. import appledouble, browsers, files, quarantine

    index = session.index
    every = bool(getattr(opts, "all", False))

    def attribute(row, name) -> bytes | None:
        if (held := doubles.get(id(row))) is not None:
            return held.get(name)
        streams = json.loads(row["streams"] or "{}")
        if name not in streams or (streams[name] or 0) > quarantine.MAX_ATTRIBUTE:
            return None
        return b"".join(files.stream(session.volume, session.disk, row, size=streams[name], ads=name))

    def read(row, limit) -> bytes:
        if (row["size"] or 0) > limit:
            raise ValueError(f"{row['size']} bytes, larger than {limit}")
        return b"".join(files.stream(session.volume, session.disk, row))

    notes, by_user = [], {}
    databases, unread, usual = 0, [], [0]       # of the databases, then of the marked files; marked files read and not listed
    for row in index.db.execute("SELECT * FROM entries WHERE kind = 'file' AND deleted = 0 AND path LIKE ?",
                                ("%" + quarantine.EVENTS_DB,)):
        databases += 1
        user = quarantine.user_of(row["path"])
        told: list = []
        try:
            wal = next((r for r in index.lookup_all(row["path"] + "-wal", case_insensitive=session.case_insensitive)
                        if r["kind"] == "file" and not r["deleted"]), None)
            db = browsers.open_database(read(row, browsers.MAX_DATABASE),
                                        read(wal, browsers.MAX_DATABASE) if wal is not None else None, told)
            by_user[user] = quarantine.events(db, told) if db is not None else {}
        except Exception as exc:
            told.append(f"not read: {failed_because(exc)}")
        notes.extend(f"{cli._printable(row['path'])}: {cli._printable(t)}" for t in told
                     if not t.startswith("write-ahead log applied"))
        unread.extend(f"{cli._printable(row['path'])}: {cli._printable(t)}" for t in norows.trouble_of(told))
    of_databases = len(notes)
    marked = _one_copy(index.db.execute("SELECT * FROM entries WHERE deleted = 0 AND streams LIKE ?",
                                        (f'%"{quarantine.ATTRIBUTE}"%',)))
    # and what macOS wrote in ._ files, on a volume (or in an archive) that has no place for attributes
    doubles: dict = {}                  # by id() of a row of `marked`
    beside, lost, others = 0, [], 0
    for row in _one_copy(index.db.execute("SELECT * FROM entries WHERE kind = 'file' AND deleted = 0 AND name LIKE '.\\_%' ESCAPE '\\'")):
        try:
            double = appledouble.read(session.volume, session.disk, row)
        except Exception as exc:
            lost.append(f"{cli._printable(row['path'])}: not read: {cli._printable(failed_because(exc))}")
            continue
        if double is None:
            continue
        beside += 1
        lost.extend(f"{cli._printable(row['path'])}: {cli._printable(p)}" for p in double.problems)
        held = {n: v for n in (quarantine.ATTRIBUTE, quarantine.WHERE_FROMS, quarantine.DOWNLOADED) if (v := double.value(n)) is not None}
        for n in [n for n, v in held.items() if len(v) > quarantine.MAX_ATTRIBUTE]:
            lost.append(f"{cli._printable(row['path'])}: {n} is {len(held.pop(n))} bytes, more than is read")
        if not held.keys() - {quarantine.DOWNLOADED}:
            others += 1
            continue
        about = next((r for r in index.lookup_all(appledouble.belongs_to(row["path"])) if not r["deleted"]), None)
        marked.append({"path": about["path"] if about else appledouble.belongs_to(row["path"]), "btime": about["btime"] if about else None,
                       "size": about["size"] if about else None, "from": row["path"], "there": about is not None})
        doubles[id(marked[-1])] = held
    notes.extend(lost)
    log(f"reading {len(marked)} marked file(s) and {len(by_user)} quarantine event database(s)")

    def rows(result):
        counts = {"marked": len(marked), **({"appledouble": beside} if beside else {}), "downloads": 0, "events": sum(map(len, by_user.values())),
                  "events_without_file": 0}
        seen = set()
        for row in marked:
            try:
                attr = quarantine.parse_attribute(attribute(row, quarantine.ATTRIBUTE) or b"")
                froms = quarantine.where_froms(attribute(row, quarantine.WHERE_FROMS) or b"")
                when = quarantine.downloaded(attribute(row, quarantine.DOWNLOADED) or b"")
            except Exception as exc:
                notes.append(f"{cli._printable(row['path'])}: {cli._printable(failed_because(exc))}")
                continue
            if attr is None and froms and id(row) in doubles:
                attr = {"flags": None, "time": None, "agent": None, "event": None}      # its quarantine was removed, and not its where-from
            if attr is None:
                notes.append(f"{cli._printable(row['path'])}: a {quarantine.ATTRIBUTE} value not in its usual form")
                continue
            download = bool(attr["event"] or froms)
            if not download and not every:
                usual[0] += 1
                continue
            user = quarantine.user_of(row["path"])
            event = by_user.get(user, {}).get(attr["event"]) if attr["event"] else None
            if event is None and attr["event"]:
                event = next((e[attr["event"]] for e in by_user.values() if attr["event"] in e), None)
            note = None
            if attr["event"]:
                seen.add(attr["event"])
                if event is None:
                    note = "its quarantine event is not in the user's events database (cleared, or another machine's)"
            if id(row) in doubles:
                note = "; ".join(filter(None, [f"from {cli._printable(row['from'])}, which macOS writes and anyone can", note,
                                               None if row["there"] else "the file itself is not there"]))
            counts["downloads"] += download
            yield {"kind": "download" if download else "marked", "user": user, "path": row["path"],
                   "quarantined": _ns_text(attr["time"]), "agent": attr["agent"], "flags": f"{attr['flags']:04x}" if attr["flags"] is not None else None,
                   "event": attr["event"], "where_froms": " | ".join(froms) or None, "downloaded": _ns_text(when),
                   **_quarantine_event(event), "created": _ns_text(row["btime"]), "size": row["size"], "note": note}
        for user, found in sorted(by_user.items(), key=lambda item: item[0] or ""):
            for uuid, event in sorted(found.items(), key=lambda item: item[1]["event_time"] or 0):
                if uuid in seen:
                    continue
                counts["events_without_file"] += 1
                yield {**{c: None for c in QUARANTINE_COLUMNS}, "kind": "event", "user": user, "event": uuid,
                       **_quarantine_event(event),
                       "note": "no file on this volume carries this event (deleted, moved off it, or renamed "
                               "with its attribute removed)"}
        result.summary.update(counts)
        result.notes.append("times are UTC; quarantined is the attribute's (whole seconds), event_time the user's "
                            "event's; where_froms is the download's URL and the page it was on (kMDItemWhereFroms); "
                            "flags are the attribute's, in hex; without --all only downloads are listed (a file with "
                            "an event or a where-from), not the files sandboxed apps wrote, which macOS marks too")
        result.notes.extend(notes)

    return norows.explained(session, _simple_result("quarantine", QUARANTINE_COLUMNS, rows), lambda: [
        *([Looked("files marked with quarantine", len(marked), notes[of_databases:], usual[0],
                  asked="downloads; --all lists every marked file")] if marked or not databases else []),
        *([Looked("AppleDouble (._) files", beside, lost, others, asked="a quarantine or a where-from")] if beside or lost else []),
        Looked("quarantine event databases", databases, unread)])


def _quarantine_event(event) -> dict:
    keys = ("event_time", "event_agent", "data_url", "origin_url", "origin_title", "sender", "type")
    if event is None:
        return {k: None for k in keys}
    return {**{k: event[k] for k in keys}, "event_time": _ns_text(event["event_time"])}


def run_biome(session, opts, log) -> Result:
    """macOS Biome streams (biome.py): each record of every stream's SEGB segments, the machine's and each user's,
    decoded as protobuf, with app focus, web usage, Safari visits and menu items named."""
    from .. import biome, files

    index = session.index
    wanted = {s.lower() for s in (getattr(opts, "streams", None) or [])}
    found, others = [], 0
    for row in _one_copy(index.db.execute(
            "SELECT * FROM entries WHERE kind = 'file' AND deleted = 0 AND "
            "(path LIKE '%/Biome/streams/%' OR path LIKE '/private/var/db/biome/streams/%')")):
        where = biome.place(row["path"])
        if where is not None and (not wanted or where[0].lower() in wanted):
            found.append((where, row))
        else:
            others += where is not None
    found.sort(key=lambda item: (item[0][1], item[0][0], item[1]["path"]))
    log(f"reading {len(found)} Biome segment(s) of {len({w[:2] for w, _ in found})} stream(s)")

    notes: list = []

    def rows(result):
        counts: Counter = Counter()
        streams = set()
        for (stream, owner, _scope, tombstone, device), row in found:
            told: list = []
            try:
                if (row["size"] or 0) > biome.MAX_SEGMENT:
                    raise ValueError(f"{row['size']} bytes, larger than {biome.MAX_SEGMENT}")
                data = b"".join(files.stream(session.volume, session.disk, row))
                for e in biome.events(data, stream, told):
                    streams.add((owner, stream))
                    counts["records"] += 1
                    counts["deleted"] += e["state"] == "deleted"
                    if device is not None:
                        counts["other_devices"] += 1
                    cleared = e["fields"] is None and (e["detail"] or "").endswith("cleared: zeros)")
                    counts["cleared"] += cleared
                    counts["crc_failed"] += not e["crc_ok"] and not cleared
                    yield {**e, "stream": stream, "owner": owner, "segment": row["path"], "tombstone": tombstone, "device": device,
                           "time": _ns_text(e["time"]), "end": _ns_text(e["end"]),
                           "written": _ns_text(e["written"])}
            except Exception as exc:
                told.append(f"not read: {failed_because(exc)}")
            notes.extend(f"{cli._printable(row['path'])}: {cli._printable(t)}" for t in told)
        result.summary.update(segments=len(found), streams=len(streams), **counts)
        result.notes.append("times are UTC; time, end, app, event and detail are named for App.InFocus, "
                            "_DKEvent.App.InFocus, App.WebUsage, _DKEvent.Safari.History and App.MenuItem (fields read "
                            "against what a macOS 27 VM did); every record's protobuf is in fields, decoded without a "
                            "schema (field: value; a double there is often a Cocoa time, seconds from 2001, and some "
                            "streams keep Unix seconds); written is when Biome wrote the record")
        if counts["other_devices"]:
            result.notes.append(f"{counts['other_devices']} record(s) are of other devices of the same account, in the streams' remote folders: what "
                                f"they tell was done there and not on this one. `device` has the other device's identifier")
        if not found:
            result.notes.append("no Biome segments found (macOS 14 and later keep them in ~/Library/Biome/streams and "
                                "/private/var/db/biome/streams: open the Data volume, or macOS as it boots)")
        result.notes.extend(notes)

    return norows.explained(session, _simple_result("biome", BIOME_COLUMNS, rows), lambda: [
        Looked("Biome segments", len(found), notes, aside=others, asked="the streams named",
               hint="macOS 14 and later keep them on the Data volume")])


def _spotlight_scope(folder: str) -> str:
    """What a store indexes, by where it is: this volume (its IDs are this volume's inodes), the boot or Preboot
    volume (macOS 27 keeps their stores in /private/var/db/Spotlight-V100), or an app's content (CoreSpotlight)."""
    if _VOLUME_STORE.match(folder):
        return "this volume"
    for name in ("BootVolume", "Preboot"):
        if f"/Spotlight-V100/{name}/" in folder:
            return f"{name} volume"
    return "app content (CoreSpotlight)" if folder.endswith(".spotlightV3") or "CoreSpotlight" in folder \
        else "another volume or app"


def _one_or_many(value) -> list:
    """A Spotlight property's values as a list: a store gives a list where the property is marked many-valued, else one
    value (or none)."""
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def run_spotlight(session, opts, log) -> Result:
    """macOS Spotlight (spotlight.py): each item of each store.db (and the items only in its .store.db copy) with
    its path, whether its inode is still on the volume, and the metadata Spotlight kept: kind, dates, last use, use
    count, download source; with `attributes`, every value as JSON."""
    from .. import files, spotlight as SP

    index = session.index
    gone_only = bool(getattr(opts, "deleted_only", False))
    every = bool(getattr(opts, "attributes", False))
    grep = (getattr(opts, "grep", None) or "").lower()
    stores = [r for r in index.db.execute("SELECT * FROM entries WHERE kind = 'file' AND deleted = 0 AND "
                                          "name IN ('store.db', '.store.db')")]
    by_folder: dict = {}
    for r in stores:
        by_folder.setdefault(r["parent_path"], {})[r["name"]] = r
    log(f"reading {len(by_folder)} Spotlight store(s)")
    notes: list = []

    def read(row, limit):
        if (row["size"] or 0) > limit:
            raise ValueError(f"{row['size']} bytes, larger than {limit}")
        return b"".join(files.stream(session.volume, session.disk, row))

    def sibling(folder, name):
        return next((r for r in index.lookup_all(f"{folder}/{name}", case_insensitive=session.case_insensitive)
                     if r["kind"] == "file" and not r["deleted"]), None)

    def text(value):
        if value is None:
            return None
        if isinstance(value, list):
            return " | ".join(str(text(v)) for v in value) or None
        return value.hex() if isinstance(value, bytes) else value

    def plain(value):
        if isinstance(value, bytes):
            return value.hex()
        if isinstance(value, list):
            return [plain(v) for v in value]
        return value

    def rows(result):
        import unicodedata

        counts: Counter = Counter()
        from ..apple import DATA_TAG, MOUNT_TAG

        tags = DATA_TAG | MOUNT_TAG
        # (the Data volume's?, inode) -> its names (NFC), read once. A merged Mac view (apple.MergedMacFS) keeps a
        # Data volume entry's inode with a tag bit, and a Spotlight store's item IDs are the bare inodes of the volume
        # the store is on, so both are keyed by volume and bare inode (the engineering review's D-419: on a merged
        # view every Data volume item was "missing")
        on_volume: dict = {}
        if by_folder:
            for r in index.db.execute("SELECT ref, name FROM entries WHERE deleted = 0 AND ref IS NOT NULL"):
                ref = r["ref"]
                key = (bool(ref & tags), ref & ~tags) if isinstance(ref, int) else (False, ref)
                on_volume.setdefault(key, set()).add(unicodedata.normalize("NFC", r["name"]))
        for folder, copies in sorted(by_folder.items()):
            if "store.db" not in copies and ".store.db" not in copies:
                continue
            try:
                maps = {}
                for n in (1, 2, 4, 5):
                    data, offs = sibling(folder, f"dbStr-{n}.map.data"), sibling(folder, f"dbStr-{n}.map.offsets")
                    if data is not None and offs is not None:
                        maps[n] = (read(data, SP.MAX_MAP), read(offs, SP.MAX_MAP))
            except Exception as exc:
                notes.append(f"{cli._printable(folder)}: its dbStr files not read: {cli._printable(failed_because(exc))}")
                continue
            seen: set = set()
            scope = _spotlight_scope(folder)
            here = scope == "this volume"
            for copy in ("store.db", ".store.db"):
                row = copies.get(copy)
                if row is None:
                    continue
                data_side = isinstance(row["ref"], int) and bool(row["ref"] & tags)    # the store on the Data volume
                told: list = []
                try:
                    store = SP.Store(read(row, SP.MAX_STORE))
                    if store.tables_in_maps:
                        if not {1, 2} <= set(maps):
                            raise ValueError("its tables are in dbStr-N.map files, which are not beside it")
                        tables = SP.Tables().from_maps(maps)
                    else:
                        tables = store.tables()

                    def walk(told):
                        """The store's items, read again each pass: the items are not all kept at once."""
                        budget = [SP.MAX_ITEMS]
                        for _page, data in store.metadata(told):
                            yield from SP.items(data, tables, told, budget)

                    named = {}          # pass 1: each item's parent and name, for the paths
                    for it in walk(told):
                        n = it["values"].get("_kMDItemFileName") or it["values"].get("kMDItemDisplayName")
                        named[it["id"]] = (it["parent"], n if isinstance(n, str) else "")
                except Exception as exc:
                    notes.append(f"{cli._printable(row['path'])}: not read: {cli._printable(failed_because(exc))}")
                    continue
                notes.extend(f"{cli._printable(row['path'])}: {cli._printable(t)}" for t in told)
                counts["stores"] += copy == "store.db"
                places = SP.paths(named)
                del named
                for it in walk([]):     # pass 2: the rows (its notes were given by pass 1)
                    key = (it["id"], it["updated"])
                    if key in seen:
                        continue
                    seen.add(key)
                    counts["items"] += 1
                    v = it["values"]
                    name = v.get("_kMDItemFileName") or v.get("kMDItemDisplayName")
                    name = name if isinstance(name, str) else None
                    path = places.get(it["id"])
                    live = on_volume.get((data_side, it["id"]))
                    if not here or it["id"] == 1:
                        state = None
                    elif not live:
                        state = "missing"
                    elif name is None or unicodedata.normalize("NFC", name) in live:
                        state = "live"
                    else:
                        state = "renamed"
                    if not name:
                        title = v.get("kMDItemTitle") or v.get("kMDItemDisplayName")
                        name = text(title) if isinstance(title, (str, list)) else None
                    if state:
                        counts[f"on_volume_{state}"] += 1
                    if gone_only and state != "missing" and state != "renamed" or \
                            grep and grep not in (path or name or "").lower():
                        continue
                    url = v.get("kMDItemContentURL") or v.get("kMDItemURL")
                    out = {
                        "scope": scope, "path": path if scope != "app content (CoreSpotlight)" else None,
                        "name": name, "on_volume": state, "id": it["id"], "parent_id": it["parent"],
                        "kind": text(v.get("kMDItemKind")), "content_type": text(v.get("kMDItemContentType")),
                        "app": text(v.get("_kMDItemBundleID")), "url": text(url),
                        "created": _ns_text(v.get("_kMDItemCreationDate") or v.get("kMDItemContentCreationDate")),
                        "modified": _ns_text(v.get("kMDItemContentModificationDate")),
                        "added": _ns_text(v.get("kMDItemDateAdded")),
                        "last_used": _ns_text(v.get("kMDItemLastUsedDate")),
                        "use_count": v.get("kMDItemUseCount"),
                        # one date or a list, as the store's property says: one was iterated as a list and raised
                        # TypeError out of the run (the engineering review's D-432)
                        "used_dates": " | ".join(_ns_text(d) for d in _one_or_many(v.get("kMDItemUsedDates"))
                                                 if d) or None,
                        "downloaded": " | ".join(_ns_text(d) for d in _one_or_many(v.get("kMDItemDownloadedDate"))
                                                 if d) or None,
                        "where_froms": text(v.get("kMDItemWhereFroms")),
                        "size": v.get("kMDItemLogicalSize"), "owner_uid": v.get("_kMDItemOwnerUserID"),
                        "updated": _ns_text(it["updated"] * 1000) if it["updated"] else None,
                        "store": folder, "copy": copy, "note": it["note"],
                        "attributes": json.dumps({k: plain(x) for k, x in sorted(v.items())}) if every else None}
                    if it["id"] == 1 and not v.get("_kMDItemFileName"):
                        out["note"] = "the store's own record"
                    elif path is None and it["id"] != 2 and here:
                        out["note"] = "; ".join(filter(None, [out["note"], "its parent is not in the store: no path"]))
                    # The JSON is ASCII, its control characters escaped by json itself.
                    yield {k: cli._printable(x) if isinstance(x, str) and k != "attributes" else x
                           for k, x in out.items()}
        result.summary.update(counts)
        result.notes.append(
            "times are UTC; path is built from the store's own parents and names; scope is what the store indexes "
            "(this volume, the boot or Preboot volume, or an app's content, whose items are not files); on_volume, "
            "for this volume's store, says whether the item's ID (its inode) is on the volume now (live; missing: no "
            "live file has it: deleted, or moved off the volume; renamed: a live file has the ID under another "
            "name); created, modified, added, last_used, use_count and where_froms "
            "are what Spotlight recorded when it last indexed the item (updated); copy .store.db rows are items only "
            "in the store's second copy")
        if not by_folder:
            result.notes.append("no Spotlight stores found (macOS keeps one per volume in "
                                "/.Spotlight-V100/Store-V2: open the Data volume, or an external drive's volume)")
        result.notes.extend(notes)

    result = _simple_result("spotlight", SPOTLIGHT_COLUMNS, rows)
    return norows.explained(session, result, lambda: [
        Looked("Spotlight stores", len(by_folder), notes, result.summary.get("items", 0),
               hint="macOS keeps one per volume, on the Data volume and on external drives")])


def run_ds_store(session, opts, log) -> Result:
    """macOS .DS_Store (dsstore.py): for each folder's .DS_Store, one row per item the Finder recorded (its recorded
    modification time, sizes, icon position, comment, Trash put-back name and folder), whether it is in the folder
    now, and earlier copies of records found in the file's unused space; with `records`, one row per record."""
    from .. import dsstore, files

    index = session.index
    per_record = bool(getattr(opts, "records", False))
    under = (getattr(opts, "under", None) or "/").rstrip("/")
    # as the volume compares names: on a case-insensitive one (HFS+, APFS by default) --under /users found nothing
    # under /Users (the engineering review's D-433)
    fold = str.casefold if session.case_insensitive else (lambda text: text)
    stores = [r for r in index.db.execute("SELECT * FROM entries WHERE kind = 'file' AND deleted = 0 AND name = ?",
                                          (".DS_Store",))
              if not under or fold(r["path"]) == fold(under + "/.DS_Store") or fold(r["path"]).startswith(fold(under + "/"))]
    stores.sort(key=lambda r: r["path"])
    log(f"reading {len(stores)} .DS_Store file(s)")
    notes: list = []

    def present(folder: str) -> set:
        names = {r["name"] for r in index.db.execute(
            "SELECT name FROM entries WHERE deleted = 0 AND parent_path = ?", (folder or "/",))}
        return {n.lower() for n in names} if session.case_insensitive else names

    def rows(result):
        counts: Counter = Counter()
        for row in stores:
            folder = row["path"].rsplit("/", 1)[0] or "/"
            try:
                if (row["size"] or 0) > dsstore.MAX_FILE:
                    raise ValueError(f"{row['size']} bytes, larger than {dsstore.MAX_FILE}")
                data = b"".join(files.stream(session.volume, session.disk, row))
                store = dsstore.Store(data)
                told: list = []
                live = store.records(told)
                earlier = store.earlier(live)
            except Exception as exc:
                notes.append(f"{cli._printable(row['path'])}: not read: {cli._printable(failed_because(exc))}")
                continue
            notes.extend(f"{cli._printable(row['path'])}: {cli._printable(t)}" for t in told)
            counts["files"] += 1
            here = present(folder if folder != "/" else "/")
            stamp = _ns_text(row["mtime"])

            def there(name):
                if name == "." or "/" in name:      # the folder itself, or a path rather than a name
                    return None
                return (name.lower() if session.case_insensitive else name) in here

            records = [(r, "live") for r in live] + [(r, "earlier copy") for r in earlier]
            counts["records"] += len(live)
            counts["earlier_copies"] += len(earlier)
            if per_record:
                for r, state in records:
                    yield {k: cli._printable(v) if isinstance(v, str) else v for k, v in {
                        "folder": folder, "name": r["name"], "in_folder": there(r["name"]), "state": state,
                        "code": r["code"], "meaning": dsstore.CODES.get(r["code"]), "type": r["type"],
                        "value": _ns_text(dsstore.time_ns(r)) if dsstore.time_ns(r) is not None
                        else dsstore.describe(r), "offset": r["offset"], "source": row["path"],
                        "source_modified": stamp}.items()}
                continue
            items: dict = {}
            for r, state in records:
                items.setdefault((r["name"], state), []).append(r)
            for (name, state), recs in items.items():
                by = {r["code"]: r for r in recs}

                def value(*codes):
                    found = next((by[c] for c in codes if c in by), None)
                    if found is None:
                        return None
                    ns = dsstore.time_ns(found)
                    return _ns_text(ns) if ns is not None else dsstore.describe(found)

                inside = there(name)
                counts["items"] += 1
                counts["items_not_in_folder"] += inside is False
                named = {"modD", "moDD", "ph1S", "lg1S", "Iloc", "cmmt", "ptbN", "ptbL"}
                yield {k: cli._printable(v) if isinstance(v, str) else v for k, v in {
                    "folder": folder, "name": name, "in_folder": inside, "state": state,
                    "modified": value("moDD", "modD"), "physical_size": value("ph1S"), "logical_size": value("lg1S"),
                    "icon_location": value("Iloc"), "comment": value("cmmt"), "put_back_name": value("ptbN"),
                    "put_back_folder": value("ptbL"),
                    "other": ", ".join(sorted(c for c in by if c not in named)) or None,
                    "source": row["path"], "source_modified": stamp,
                    "note": "the folder's own view settings" if name == "." else
                    "a path, not a name in this folder (on a macOS 27 VM, /Applications/.DS_Store named "
                    "/Calculator.app, with the system volume's time: most likely an app of /System/Applications, "
                    "which the Finder shows in Applications)" if "/" in name else
                    "not in this folder now (deleted, moved or renamed since the Finder recorded it)"
                    if inside is False else None}.items()}
        result.summary.update(counts)
        result.notes.append(
            "times are UTC; a .DS_Store keeps what the Finder recorded about a folder's items, so an item can be "
            "listed that is no longer there (in_folder false); modified is the item's modification time when the "
            "Finder recorded it; put_back_name and put_back_folder (in .Trashes) are a trashed item's original name "
            "and folder; an earlier copy is a record found in the file's unused space, different from the live ones")
        if not stores:
            result.notes.append("no .DS_Store files found")
        result.notes.extend(notes)

    return norows.explained(
        session, _simple_result("ds-store", DS_STORE_RECORD_COLUMNS if per_record else DS_STORE_COLUMNS, rows), lambda: [
            Looked(".DS_Store files" + (f" in {cli._printable(under)}" if under else ""), len(stores), notes,
                   places=[under] if under else None)])


def _no_page_files(session, folder: str) -> tuple[str, str]:
    """(why there is no FSEvents page file to read in `folder`, which of ops.NO_ROWS that is): no such folder, one the
    index could not list, and one that is there without page files are three facts."""
    from .. import fsevents

    index, shown = session.index, cli._printable(folder)
    start = f"no FSEvents page files in {shown}"
    if (above := index.unread_above(folder)) is not None:
        return (f"{start} could be looked for: {cli._printable(above[0])} could not be read when the volume was indexed "
                f"({cli._printable(str(above[1]))[:200]}), so whether it holds any is not known"), "not read"
    named = index.lookup_all(folder, case_insensitive=session.case_insensitive)
    there = [r for r in named if not r["deleted"]]
    held = index.db.execute("SELECT name, deleted FROM entries WHERE parent_path = ?"
                            + (" COLLATE NOCASE" if session.case_insensitive else ""), (folder,)).fetchall()
    gone = sum(1 for r in held if r["deleted"] and fsevents.NAME.match(r["name"]))
    if not there and any(r["kind"] == "dir" for r in named):
        return (f"{start}: the folder was deleted, and is listed as a deleted one only"
                + (f"; {gone} deleted page file(s) are listed in it, and not read here (export them to read them)" if gone
                   else ", with no page file in it")), "not found"
    if not there:
        return (f"{start}: there is no such folder on this volume (each volume macOS mounts keeps its own: open the Data "
                f"volume for the user's files, or an external drive's volume)"
                + (f"; {n} folder(s) of the volume that could not be read are not named, so it may be in one"
                   if (n := index.unread_unnamed()) else "")), "not found"
    if there[0]["kind"] != "dir":
        return f"{start}: it is a {there[0]['kind']}, not a folder", "not found"
    live = sorted(r["name"] for r in held if not r["deleted"])
    return (f"{start}: the folder is there and holds "
            + (", ".join(cli._printable(n)[:80] for n in live[:5]) + (f" and {len(live) - 5} more" if len(live) > 5 else "")
               or "nothing")
            + (f"; {gone} deleted page file(s) are listed there, and not read here (export them to read them)"
               if gone else "")
            + "; page files reach the disk when a page fills and at a clean shutdown"), "not found"


def run_fsevents(session, opts, log) -> Result:
    """macOS FSEvents (fsevents.py): every record of the volume's /.fseventsd page files, in event ID order, each
    dated by the page files around it."""
    from .. import files, fsevents

    index = session.index
    folder = (getattr(opts, "path", None) or fsevents.FOLDER).rstrip("/") or "/"
    grep = (getattr(opts, "grep", None) or "").lower()
    wanted = set(getattr(opts, "flags", None) or [])
    unknown = wanted - set(fsevents.FLAG_NAMES)
    if unknown:
        raise ValueError(f"no such flag: {', '.join(sorted(unknown))} (flags: {', '.join(fsevents.FLAG_NAMES)})")
    pages = sorted((r for r in index.db.execute(
        "SELECT * FROM entries WHERE kind = 'file' AND deleted = 0 AND parent_path = ?"
        + (" COLLATE NOCASE" if session.case_insensitive else ""), (folder,)) if fsevents.NAME.match(r["name"])),
        key=lambda r: int(r["name"], 16))
    none_here, missing = _no_page_files(session, folder) if not pages else ("", "")
    # said as the run starts, in its first progress message, not only in the result's notes (the MCP server's
    # round r1203: agents ran it to learn the volume had none)
    log(none_here if not pages else f"reading {len(pages)} FSEvents page file(s) in {folder}")

    def rows(result):
        counts: Counter = Counter()
        notes, found = [], []
        unread, damaged, before = 0, 0, None
        for row in pages:
            told: list = []
            try:
                if (row["size"] or 0) > fsevents.MAX_FILE:
                    raise ValueError(f"{row['size']} bytes, larger than {fsevents.MAX_FILE}")
                data = fsevents.decompress(b"".join(files.stream(session.volume, session.disk, row)), told)
                for r in fsevents.records(data, told):
                    counts[r["version"]] += 1
                    found.append({**r, "page_file": row["name"], "after": before, "written": row["mtime"]})
                damaged += bool(told)
                if not data and row["size"] and not told:
                    told.append(f"none of its {row['size']} bytes hold a page")
                    damaged += 1
            except Exception as exc:
                told.append(f"not read: {failed_because(exc)}")
                unread += 1
            notes.extend(f"{cli._printable(row['path'])}: {cli._printable(t)}" for t in told)
            before = row["mtime"]
        found.sort(key=lambda r: r["event_id"])
        pairs = fsevents.renames(found)
        by_id = {r["event_id"]: r for r in found} if pairs else {}
        shown = 0
        for r in found:
            path = cli._printable(fsevents.path_text(r["path"]))
            names = fsevents.flag_names(r["flags"])
            if grep and grep not in path.lower() or wanted and not wanted.intersection(names):
                continue
            shown += 1
            pair = pairs.get(r["event_id"])
            yield {"event_id": r["event_id"], "path": path, "flags": ", ".join(names),
                   "kind": fsevents.kind(r["flags"]), "node": r["node"],
                   "rename_pair": cli._printable(fsevents.path_text(by_id[pair]["path"])) if pair else None,
                   "previous_page_written": _ns_text(r["after"]), "page_written": _ns_text(r["written"]),
                   "page_file": r["page_file"], "flags_hex": f"{r['flags']:08x}", "version": r["version"]}
        uuid = next((r for r in index.lookup_all(folder.rstrip("/") + "/fseventsd-uuid",
                                                 case_insensitive=session.case_insensitive)
                     if r["kind"] == "file" and not r["deleted"]), None)
        result.summary.update(page_files=len(pages), records=len(found), shown=shown, renames_paired=len(pairs) // 2,
                              **{f"pages_{v}": counts[v] for v in sorted(counts)})
        if not pages:
            norows.no_rows(result, [(missing, none_here)])
        elif not found and (unread or damaged):
            norows.no_rows(result, [("not read", f"{len(pages)} FSEvents page file(s) found in {folder}, and no record could "
                                   f"be read: {unread} not read, {damaged} damaged or cut short, "
                                   f"{len(pages) - unread - damaged} read whole and empty")])
        elif not found:
            norows.no_rows(result, [("empty", f"{len(pages)} FSEvents page file(s) in {folder} read whole, and they hold no "
                                   f"record")])
        elif not shown:
            norows.no_rows(result, [("left out", f"{len(found)} FSEvents record(s) read, none of them with the path text or "
                                   f"the flags asked for")])
        if uuid is not None and (uuid["size"] or 0) <= 4096:
            text = b"".join(files.stream(session.volume, session.disk, uuid)).decode("ascii", "replace").strip()
            result.notes.append(f"fseventsd-uuid: {cli._printable(text)} (names the history these event IDs "
                                "belong to)")
        result.notes.append(
            "a record is one path's changes while its page was open, flags ORed together, under the last change's "
            "event ID; FSEvents keeps no times: page_written is when the record's page file was last written (its "
            "modification time: on a macOS 27 VM, every creation that could be checked came before it), "
            "previous_page_written when the page file before it was (changes came after it, or some seconds "
            "before, while that page was being written: up to 15 on the VM); anyone able to write the volume can "
            "change both; paths are relative to this volume's root; rename_pair is the other name of a rename "
            "whose two records are adjacent (in a macOS 27 VM's test, the lower event ID's was the old name)")
        result.notes.extend(notes)

    return _simple_result("fsevents", FSEVENTS_COLUMNS, rows)


def run_tcc(session, opts, log) -> Result:
    """macOS privacy grants (tcc.py): every TCC.db's grants and expired grants, the machine's and each user's (in
    the home folder, or on macOS 27 in tccd's container, named by its owner's uid), with the client's code
    requirement decoded."""
    from .. import browsers, files, tcc

    index = session.index

    def read(row, limit) -> bytes:
        if (row["size"] or 0) > limit:
            raise ValueError(f"{row['size']} bytes, larger than {limit}")
        return b"".join(files.stream(session.volume, session.disk, row))

    def live(path):
        return next((r for r in index.lookup_all(path, case_insensitive=session.case_insensitive)
                     if r["kind"] == "file" and not r["deleted"]), None)

    found = {row["path"]: row for row in _one_copy(index.db.execute(
        "SELECT * FROM entries WHERE kind = 'file' AND deleted = 0 AND name = 'TCC.db'")) if tcc.is_tcc_db(row["path"])}
    users, notes, unread = {}, [], []
    nameless: list = []             # accounts' files that the disk's source did not give
    folder = index.lookup_all("/private/var/db/dslocal/nodes/Default/users", case_insensitive=session.case_insensitive)
    if folder and folder[0]["kind"] == "dir":
        for row in index.walk(folder[0]["path"]):
            if row["kind"] == "file" and not row["deleted"] and row["name"].endswith(".plist"):
                try:
                    record = tcc.user_record(read(row, 1 << 20))
                except Exception as exc:
                    record = None
                    if unanswered(exc):
                        nameless.append(row["path"])
                if record:
                    users[record[0]] = record[1]
    log(f"reading {len(found)} TCC database(s)")

    def owner(path) -> tuple[str, str | None]:
        """(scope, user) of a database by where it is."""
        if path in (tcc.SYSTEM_DB, "/System/Volumes/Data" + tcc.SYSTEM_DB):
            return "system", None
        if path in tcc.IOS_DB:
            return "user", "mobile"
        container = tcc.container_of(path.removeprefix("/System/Volumes/Data"))
        if container is not None:
            meta = live(path[:path.index(container) + len(container)] + "/.com.apple.containermanagerd.metadata.plist")
            uid = None
            if meta is not None:
                try:
                    uid = tcc.container_uid(read(meta, 1 << 20))
                except Exception as exc:
                    if unanswered(exc):
                        return "user", NOT_READ
                    uid = None
            if uid is None:
                return "user", None
            return "user", users.get(uid, f"uid {uid}") + (f" (uid {uid})" if uid in users else
                                                               f" (its name {NOT_READ})" if nameless else "")
        home = path.removeprefix("/System/Volumes/Data").removesuffix(tcc.SUFFIX).split("/")
        if len(home) == 3 and home[:2] == ["", "Users"]:       # /Users/NAME
            return "user", home[2]
        return "other", None

    def rows(result):
        counts = {"databases": len(found), "grants": 0, "allowed": 0, "denied": 0, "expired": 0}
        for path, row in sorted(found.items()):
            told: list = []
            try:
                wal = live(path + "-wal")
                db = browsers.open_database(read(row, tcc.MAX_DATABASE),
                                            read(wal, tcc.MAX_DATABASE) if wal is not None else None, told)
                scope, user = owner(path)
                grants = list(tcc.read(db, told)) if db is not None else []
            except Exception as exc:
                told.append(f"not read: {failed_because(exc)}")
                grants = []
            for g in grants:
                counts["grants" if g["table"] == "access" else "expired"] += 1
                counts["allowed"] += g["access"] == "allowed"
                counts["denied"] += g["access"] == "denied"
                yield {**g, "database": path, "scope": scope, "user": user,
                       **{k: _seconds_text(g[k]) for k in ("last_modified", "last_reminded", "expired_at")}}
            notes.extend(f"{cli._printable(path)}: {cli._printable(t)}" for t in told
                         if not t.startswith("write-ahead log applied"))
            unread.extend(f"{cli._printable(path)}: {cli._printable(t)}" for t in norows.trouble_of(told))
        result.summary.update(counts)
        result.notes.append("times are UTC; access and reason are TCC's auth_value and auth_reason (reason names as "
                            "public research reads them: Apple does not document them); requirement is the code "
                            "requirement the grant was given to, as csreq prints it; a user's database on macOS 27 is "
                            "in a tccd container, named by its owner's uid")
        if not found:
            result.notes.append("no TCC.db found (macOS keeps them in /Library/Application Support/com.apple.TCC and "
                                "each user's Library, or a tccd container on macOS 27: open the Data volume, or "
                                "macOS as it boots; iOS keeps one in /private/var/mobile/Library/TCC)")
        result.notes.extend(notes)

    return norows.explained(session, _simple_result("tcc", TCC_COLUMNS, rows), lambda: [
        Looked("TCC.db databases", len(found), unread, hint="macOS keeps them on the Data volume")])


def _seconds_text(seconds):
    # finite and within datetime's years: int(inf) raised inside tcc's row generator and ended the analysis (D-423);
    # NaN fails both comparisons
    return _ns_text(int(seconds) * 1_000_000_000) if isinstance(seconds, (int, float)) and 0 < seconds < 3e11 \
        else None
