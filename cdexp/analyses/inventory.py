"""Inventory analyses, moved from ops.py with no change of behaviour (the owner's lifecycle choice of 2026-12-19: ops.py split into a module per analysis, a group at a time): crypto-inventory, sqlite, explorer and owner. ops re-exports their names."""

from __future__ import annotations

from .. import ops as _ops
from ..unread import failed_because

from .. import cli
from .. import norows
from ..norows import Looked
from .. import rawread
from .. import registry
from collections import Counter
import json
from ..ops import (EXPLORER_COLUMNS, MAX_OWNER_OFFSETS, MAX_SQLITE_FILE, OWNER_COLUMNS, Result, SQLITE_COLUMNS, _csv_line, _jsonl, _ns_text, _simple_result, shared_clauses)


def run_crypto_inventory(session, opts, log) -> Result:
    """The cryptography the volume holds or uses (cryptoinv.py; docs/design/pqc-audit.md): certificates, private keys
    (their type only), SSH keys and algorithm settings, each classified by what breaks it."""
    from collections import Counter

    from .. import cryptoinv, macsys

    log("reading certificates, keys and SSH settings")
    rows, notes = cryptoinv.find(session.volume, session.disk, session.index)
    result = _simple_result("crypto-inventory", cryptoinv.COLUMNS, lambda result: iter(rows))
    counts = Counter(r["class"] for r in rows)
    result.summary.update(rows=len(rows), **{c.replace(" ", "_").replace("-", "_"): n for c, n in counts.items()})
    result.notes.extend(notes)
    # certificates, keys and settings are looked for in the folders that Linux, macOS and Windows have for them
    below = norows.systems_below(session.index, macsys.is_macos(session.index))
    not_looked = [("not read", f"{norows.said_below(below)}: its keys, certificates and settings were not all looked for")] if below else []
    if rows:
        result.notes.extend(words for _, words in not_looked)
    result.notes.append(f"{len(rows)} item(s): " + (", ".join(f"{n} {c}" for c, n in sorted(counts.items())) or "none")
                        + f". The classes are a fixed table of {cryptoinv.TABLE_DATE} (cdexp/cryptoinv.py): what "
                          f"breaks each item, not a judgement of the system. Private keys give their type only")
    return norows.explained(session, result, lambda: [
        Looked("certificates, keys and cryptographic settings", trouble=notes.troubles())] if notes.troubles() or not below else [], said=not_looked)


def run_sqlite(session, opts, log) -> Result:
    """Any SQLite database's records (sqlitecarve.py), without SQLite: live, older copies in its -wal, and deleted ones
    carved from free space; the file and its -wal read live or deleted."""
    from .. import sqlitecarve

    index = session.index
    # SQLite's own names ignore case: --table Urls found nothing in a database whose table is urls
    wanted_tables = {t.lower() for t in getattr(opts, "table", None) or []}
    states = set(getattr(opts, "state", None) or [])
    files_found, missing = [], []
    for path in opts.path:
        entries = index.lookup_all(path, case_insensitive=session.case_insensitive)
        entry = next((e for e in entries if e["kind"] == "file"), None)
        if entry is None:
            missing.append(path)
            continue
        wal = next((e for e in index.lookup_all(entry["path"] + "-wal", case_insensitive=session.case_insensitive)
                    if e["kind"] == "file"), None)
        files_found.append((entry, wal))
    unread = norows.of_missing(session, missing)
    unfound = [words for _, words in unread]
    if not files_found:
        raise SystemExit("sqlite: " + "; ".join(unfound))

    def rows(result):
        listed, reasons = 0, list(unread)
        for entry, wal in files_found:
            notes: list = []
            shown = cli._printable(entry["path"])
            try:
                data = _ops._read_capped(session, entry, MAX_SQLITE_FILE)
            except Exception as exc:        # one file that cannot be read stops no other: its -wal is read alone
                data = None
                notes.append(f"not read: {failed_because(exc)}")
            wal_data = None
            try:
                wal_data = _ops._read_capped(session, wal, MAX_SQLITE_FILE) if wal is not None else None
            except Exception as exc:
                notes.append(f"its -wal not read, so the newest records may be missing: "
                             f"{failed_because(exc)}")
            failed = "; ".join(notes)
            tables, records = sqlitecarve.read(data, wal_data, entry["name"], notes)
            given, held = 0, set()
            for r in records:
                held.add(r.table)
                if (wanted_tables and r.table.lower() not in wanted_tables) or (states and r.state not in states):
                    continue
                listed += 1
                given += 1
                yield {"file": entry["path"], "table": r.table, "rowid": r.rowid, "state": r.state, "where": r.where,
                       "values": json.dumps({k: (v.hex() if isinstance(v, bytes) else v) for k, v in r.values.items()},
                                            ensure_ascii=False, default=str),
                       "note": "; ".join(r.notes) or None}
            if not records:
                what, why = ("not read", failed) if failed else sqlitecarve.why_no_records(data, wal_data, entry["size"])
                reasons.append((what, f"{shown}: {what if what == 'empty' else 'found, and not read'}: "
                                      + cli._printable(why.removeprefix("not read: "))))
            elif not given:
                reasons.append(("left out", f"{shown}: {len(records)} record(s) read, none of what was asked for"))
            result.notes.append(f"{shown}{' (deleted)' if entry['deleted'] else ''}: tables "
                                + (", ".join(t.name for t in tables) or "none found")
                                + (f"; -wal {'(deleted) ' if wal['deleted'] else ''}{'not ' * (wal_data is None)}read"
                                   if wal is not None else
                                   "; no -wal"))
            # why a file gave few rows or none (the MCP server's round r1225: 0 rows and no reason)
            absent = sorted(wanted_tables - {t.name.lower() for t in tables})
            if absent:
                notes.append("no table read here is named " + ", ".join(repr(n[:80]) for n in absent[:20]))
            bare = [t.name for t in tables if t.name not in held and (not wanted_tables or t.name.lower() in wanted_tables)]
            if bare:
                notes.append("no record, live or deleted, found of " + ", ".join(repr(n[:80]) for n in bare[:20])
                             + (f" and {len(bare) - 20} more" if len(bare) > 20 else ""))
            if records and not given:
                notes.append(f"{len(records)} record(s) read, none of them of the "
                             + " and ".join(w for w, on in (("table", wanted_tables), ("state", states)) if on)
                             + " asked for")
            result.notes.extend(f"{cli._printable(entry['path'])}: {cli._printable(n)}" for n in notes)
        result.summary.update(records=listed)
        if not listed:
            norows.no_rows(result, reasons)
        else:
            result.notes.extend(unfound)
        result.notes.append(f"{listed} record(s); state: live (in the newest copy of a page a table reaches), older "
                            f"copy (an earlier version of its page, in the -wal: its note says where that is from before the log was "
                            f"started again, or never committed), deleted (not necessarily by a "
                            f"DELETE: an update leaves old cells too; carved from free space, "
                            f"or in a page no table reaches); values as JSON, blobs in hex; read without SQLite, "
                            f"so a database deleted or written over is read from what is left")

    return _simple_result("sqlite", SQLITE_COLUMNS, rows)


def run_explorer(session, opts, log) -> Result:
    """Explorer's most-recently-used lists and disc burning setting (explorermru.py) in each NTUSER.DAT named (or
    under each folder named), or with none in every user's, with their transaction logs replayed. A RecentDocs entry
    no list dates is dated by the shortcut it names, in the Recent folder beside its hive."""
    from .. import explorermru, shortcuts, timezone, winsys

    found, missing = _ops._artifact_files(session, opts, shortcuts.USER_HIVES, lambda name: name.lower() == "ntuser.dat")
    found = {k: v for k, v in found.items() if not v["deleted"] and k[0].lower().endswith("/ntuser.dat")}
    log(f"reading {len(found)} NTUSER.DAT hive(s)")
    problems = []

    def rows(result):
        listed = 0
        dated: Counter = Counter()
        for (path, _deleted), row in sorted(found.items()):
            try:
                hive, _replayed, _logs = timezone.load_hive(session.volume, session.disk, session.index, row)
            except Exception as exc:
                problems.append(f"{cli._printable(path)}: {cli._printable(winsys._hive_error(path, exc))}")
                continue
            left_out: list = []
            for entry in explorermru.entries(hive, recent_shortcuts(path), left_out):
                listed += 1
                if entry["list"] == "RecentDocs":
                    dated["entries"] += 1
                    dated["estimated" if entry["used_estimate"] is not None else "bounds_only"
                          if entry["used_basis"] else "undated"] += 1
                yield {"hive": path, "user": shortcuts.user_of(path), **entry,
                       **{k: _ns_text(entry[k]) for k in ("key_written", "opened", "used_estimate", "used_not_before",
                                                          "used_not_after")}}
            problems.extend(f"{cli._printable(path)}: {cli._printable(n)}"
                            for n in left_out + registry.lookup_notes(hive))
        result.summary.update(hives=len(found), entries=listed, problems=len(problems))
        result.notes.append(f"{len(found)} NTUSER.DAT hive(s), transaction logs replayed, {listed} entries; position "
                            f"0 is each list's most recent, and key_written (UTC) is the key's last write: probably "
                            f"when it was added or moved to the front; target is the shell items' path where a value holds them (an ANSI name in it read as Windows-1252); opened (UTC) is when Office "
                            f"last opened the item, as its File MRU or Place MRU value records it")
        if dated["entries"]:
            result.summary["recent_docs"] = dict(dated)
            result.notes.append("RecentDocs keeps no time for an entry: used_estimate (UTC) is worked out, and "
                                "used_basis says from what (the last write of a list whose most recent entry it is, or "
                                "its shortcut's last modification); used_not_before and used_not_after bound it by the "
                                "order of the list and the other lists' last writes: used_not_before is likely only, "
                                "as an entry's removal also writes a key; a clock that was wrong moves them all"
                                + ("" if session.volume.fs_type == "ntfs" else "; the shortcuts' times are not used, as "
                                   "this file system may keep them in local time"))
        result.notes.extend(_ops.not_read_paths(session, missing))
        result.notes.extend(problems)

    def recent_shortcuts(hive_path):
        """When each live shortcut in the Recent folder beside this hive was last modified, by its name (Windows Vista
        on; Windows XP's is in the profile itself). Office's own Recent folder is not RecentDocs'."""
        if session.volume.fs_type != "ntfs":
            return None
        home = hive_path.rsplit("/", 1)[0]
        written = {}
        for folder in (f"{home}/Recent", f"{home}/AppData/Roaming/Microsoft/Windows/Recent"):
            for parent in session.index.lookup_all(folder, case_insensitive=True):
                if parent["kind"] == "dir" and not parent["deleted"]:
                    written.update((r["name"].lower(), r["mtime"]) for r in
                                   session.index.children(parent["path"], include_deleted=False)
                                   if r["kind"] == "file" and r["name"].lower().endswith(".lnk"))
        return lambda name: written.get(name.lower())

    result = _ops.with_clock(session, opts, log, _simple_result("explorer", EXPLORER_COLUMNS, rows),
                             ("key_written", "opened"), "the hive", _ops.REGISTRY_ELSEWHERE)
    return norows.explained(session, result, lambda: [
        Looked("users' NTUSER.DAT hives, live", len(found), problems, missing=missing, places=opts.path or None)],
        beside=lambda: norows.elsewhere(session, opts, "users' NTUSER.DAT hives", shortcuts.USER_HIVES, (key[0] for key in found), ends=("/ntuser.dat",)))


def run_owner(session, opts, log) -> Result:
    """Which file's data is at each byte offset (owner.py): one row per file whose extent covers it, or one row
    saying what the space is when none does. Offsets are the volume's, or the disk's with disk_offset; with cluster,
    FAT and exFAT cluster numbers (the start of each cluster)."""
    from .. import owner, rawread

    volume = session.volume
    offsets = list(opts.offsets or [])
    by_cluster = bool(getattr(opts, "cluster", False))
    if not offsets or len(offsets) > MAX_OWNER_OFFSETS:
        raise SystemExit(f"give from 1 to {MAX_OWNER_OFFSETS} offsets")
    if by_cluster and getattr(opts, "disk_offset", False):
        raise SystemExit("give cluster numbers or disk offsets, not both")
    if by_cluster and volume.fs_type not in ("fat", "exfat"):
        raise SystemExit(f"cluster numbers are for FAT and exFAT volumes; volume {volume.label} is "
                         f"{volume.fs_type or 'not a recognized file system'}: give byte offsets")
    # Each offset is looked up on its own: one past the end, outside the volume or not a number gets a row saying so,
    # and the rest are answered (the MCP server's round r1224: one bad offset of several failed them all). Only when
    # none can be looked up does the run end with the reasons.
    wanted, clusters, refused = [], {}, {}
    for text in offsets:
        value = None
        try:
            value = rawread.parse_number(text, "a cluster number" if by_cluster else "an offset")
            if by_cluster:
                start = owner.cluster_start(volume, value)
                if start is None:
                    raise ValueError(f"cluster {value} is outside the data area of volume {volume.label}")
                clusters[start] = value
                value = start
            elif getattr(opts, "disk_offset", False):
                if not volume.is_contiguous:
                    raise SystemExit("this volume is not one range of the disk (LVM, Storage Spaces): give volume "
                                     "offsets")
                if not volume.offset <= value < volume.offset + volume.size:
                    raise ValueError(f"disk offset {value} is outside volume {volume.label} "
                                     f"(bytes {volume.offset} to {volume.offset + volume.size - 1} of the disk)")
                value -= volume.offset
            elif value >= volume.size:
                raise ValueError(f"offset {value} is past the end of volume {volume.label} ({volume.size} bytes)")
        except ValueError as exc:
            refused[len(wanted)] = (text, value, str(exc))
            wanted.append(None)
            continue
        wanted.append(value)
    if all(v is None for v in wanted):
        raise SystemExit("; ".join(reason for _, _, reason in refused.values()))
    log("reading where each file's data is (once per index)")
    table = owner.build(volume, session.index, log)
    result = Result("owner", [(c, c.replace("_", " ")) for c in OWNER_COLUMNS], [], {})

    unread = getattr(session.disk, "unread_sectors", None) if volume.is_contiguous else None

    def unread_note(value: int) -> str | None:
        """When the disk image says its acquisition could not read the bytes at this offset (EWF's error2, AFF's
        missing pages, AFF4's aff4:UnreadableData; the cdexp MCP server's round 33)."""
        try:
            ranges = unread(volume.offset + value, 1) if unread else []
        except Exception:
            return None
        if not ranges:
            return None
        first, count = ranges[0]
        where = f"sector {first}" if count == 1 else f"sectors {first} to {first + count - 1}"
        return (f"in a range not read (read error): the acquisition could not read disk {where}, so the image's "
                f"bytes here are not the disk's")

    def looked_up():
        for number, value in enumerate(wanted):
            if number in refused:
                text, given, reason = refused[number]
                as_disk = getattr(opts, "disk_offset", False)
                yield {**{c: None for c in OWNER_COLUMNS}, "note": f"not looked up: {reason}",
                       "cluster" if by_cluster else "disk_offset" if as_disk else "offset": given}
                continue
            found = owner.lookup(volume, session.index, table, value)
            base = {"offset": value, "disk_offset": volume.offset + value if volume.is_contiguous else None,
                    "cluster": clusters.get(value)}
            extra = unread_note(value)
            if extra:
                found = {**found, "note": "; ".join(filter(None, [extra, found["note"]]))}
            if not found["owners"]:
                yield {**{c: None for c in OWNER_COLUMNS[3:-1]}, **base, "note": found["note"]}
            for item in found["owners"]:
                yield {**base, "path": item["path"], "stream": item["stream"], "deleted": item["deleted"],
                       "claimed": item["claimed"],
                       "offset_in_file": item["offset_in_file"], "extent": item["extent"],
                       "mft_record": item.get("mft_record"), "mft_record_is": item.get("mft_record_is"),
                       "note": found["note"]}

    def rows():
        # The same long explanation in many rows' notes is said once (the MCP server's round r1218: rm#3's 16 offsets
        # gave 16 near-identical notes): each row keeps what is its own and a [N] for the rest, said in the notes
        listed = list(looked_up())
        notes, legend = shared_clauses([r["note"] for r in listed])
        for row, note in zip(listed, notes):
            row["note"] = note
        for n, (text, count) in enumerate(legend, 1):
            result.notes.append(f"[{n}] in {count} rows' notes: {text}")
        yield from listed

    def as_csv(rows, _summary):
        yield _csv_line(OWNER_COLUMNS)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in OWNER_COLUMNS])

    result.rows = rows()
    result.renderers = {"csv": as_csv, "json": _jsonl}
    return result
