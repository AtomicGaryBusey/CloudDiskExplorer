"""Event, network and browser analyses, moved from ops.py with no change of behaviour (the owner's lifecycle choice of 2026-12-19: ops.py split into a module per analysis, a group at a time): evtx, pcap and browser-history. ops re-exports their names."""

from __future__ import annotations

from .. import ops as _ops

from .. import cli
from ..bounded import Capped, Table
from .. import norows
from ..account import NOT_READ
from ..norows import Looked
from ..unread import answered, failed_because, unanswered
from collections import Counter
import bisect
import collections
import datetime
import json
import re
import struct
import time
import types
from ..ops import (BROWSER_COLUMNS, CLEARING_PROVIDERS, DHCP_ADAPTER_WINDOW_NS, EVTX_CHUNK_SIGNATURE, EVTX_COLUMNS, EVTX_DEFAULT, EVTX_RANGE_COLUMNS, EVT_DEFAULT, HISTORY_REACH_NS, IE_SAME_VISIT_NS, MAX_ADAPTERS_KEPT, MAX_LOGGED_ADDRESSES, MAX_LOGGED_TIMES, MAX_PCAP_AGENTS, MAX_SNIFFED, PCAP_COLUMNS, PCAP_SUFFIXES, Result, _MSHIST_DATES, _csv_line, _ext_layout, _jsonl, clock_corrected, evtx_pairs)

EVTX_USUAL = re.compile(r"(?i)^/windows/system32/(?:winevt/logs|config)/.")       # where evtx looks with no path given
EVTX_WIDE = re.compile(r"(?i)^/(?:windows|winnt)/system32/(?:winevt/logs|config)/.")
EVTX_ENDS = (".evtx", ".evt")


def _dhcp_adapter(adapters: list, ns: int) -> str:
    """The adapter a Dhcp 1007 (which names its card by MAC address only) most likely was: the Tcpip 4201 connection
    in the same log within DHCP_ADAPTER_WINDOW_NS before it, an inference by time (the MCP server's round r1219; on the
    Hacking Case each 1007 came 1 to 3 minutes after a 4201 of the one adapter). Two adapters in the window: said
    so, neither chosen."""
    near = [(t, d) for t, d in adapters if 0 <= ns - t <= DHCP_ADAPTER_WINDOW_NS]
    if not near:
        return ""
    devices = list(dict.fromkeys(d for _, d in near))
    if len(devices) > 1:
        return (f". Adapters connected in the {DHCP_ADAPTER_WINDOW_NS // 10**9} s before it (Tcpip 4201): "
                f"{', '.join(devices[:4])}: which was this card is not known")
    t, device = near[-1]
    return (f". Likely adapter {device}: it connected (Tcpip 4201) {round((ns - t) / 1e9)} s before, in this log; "
            f"an inference by time, as the event names no adapter")


def _carved_evtx(session, told: list, log):
    """evtx --free: the records of event log chunks in the volume's free space (NTFS's $Bitmap, ext's block bitmaps).
    A chunk is 64 KiB at a 4 KiB boundary of its file (after the 4 KiB file header), so on the volume it starts at a
    multiple of 4 KiB, or of the cluster where clusters are smaller: a signature elsewhere is not a chunk's start."""
    from .. import evtx, freesearch

    volume = session.volume
    if volume.fs_type == "ntfs":
        try:
            runs, unit = freesearch.ntfs_free_runs(volume, told)
        except ValueError as exc:
            told.append(f"--free: {exc}: its free space was not searched")
            return
        fh = volume.fh
    elif volume.fs_type == "ext":
        fs, layout, notes = _ext_layout(session, "evtx --free")
        runs, unit, fh = freesearch.ext_free_runs(layout, notes), layout.block_size, fs.fh
        told.extend(notes)
    else:
        told.append(f"--free reads NTFS and ext free space; this volume is {volume.fs_type}")
        return
    step = min(unit, 4096)
    regex, names, longest = freesearch.compile_patterns([], [EVTX_CHUNK_SIGNATURE], False)
    place = getattr(volume, "offset", None) if getattr(volume, "is_contiguous", False) else None

    def prefetch(pieces):
        if place is not None and hasattr(session.disk, "prefetch_ranges"):
            session.disk.prefetch_ranges([(place + offset, length) for offset, length in pieces])

    log(f"--free: {sum(c for _, c in runs) * unit >> 20} MiB of free space to search for event log chunks")
    offsets = (hit["offset"] for hit in freesearch.search(fh, runs, unit, regex, names, longest, prefetch, log,
                                                          notes=told) if hit["offset"] % step == 0)

    def read_at(offset, length):
        fh.seek(offset)
        return fh.read(length)
    yield from evtx.carve(read_at, offsets, told)


def _audit_policies(session, result, records: dict) -> None:
    """Into the summary and the notes: what each installation whose own Security log was read was set to audit.
    `records`: {log's path: its records}."""
    from .. import auditpolicy, timezone

    policies = []
    logs = [path for path in records if auditpolicy.config_folder(path)]
    # The volume's own installation first: copies of its log, however many, must not take its place
    logs.sort(key=lambda path: (timezone.location(auditpolicy.config_folder(path) + "/SECURITY") != "system", path))
    for path in logs[:timezone.MAX_HIVES]:
        policy = auditpolicy.of_log(session.volume, session.disk, session.index, path)
        policies.append({key: cli._time(value) if key == "written" and value is not None else value
                         for key, value in policy.items()})
        result.notes.append(auditpolicy.said(policy, records[path]))
    if len(logs) > len(policies):
        result.notes.append(f"{len(logs) - len(policies)} more Security log(s): what Windows was set to audit there was "
                            f"not looked up (only for {timezone.MAX_HIVES} logs)")
    result.summary["audit_policy"] = policies


def _evtx_ranges(session, found: dict, missing: list, places: list, default: bool, log) -> Result:
    """`evtx --ranges`: one row per log, its oldest and newest record's number and written time, and no record
    decoded (the MCP server, 2026-11-12: whether a live log still holds a shadow copy's oldest record could not be
    told without reading both whole). An .evtx is read by its headers alone (evtx.record_range); an .evt, which is
    small and whose header is stale in a log not closed cleanly, is read whole."""
    from .. import evt, evtx, files

    def when(ns):
        return cli._time_full(ns) if ns is not None else None

    rows, unread = [], 0
    for count, (path, entry) in enumerate(sorted(found.items())):
        log(f"reading the headers of {count + 1} of {len(found)}: {cli._printable(path)}")
        row = dict.fromkeys(EVTX_RANGE_COLUMNS)
        row["file"] = path
        told: list[str] = []
        size = entry["size"] or 0
        try:
            if size > evtx.MAX_EVTX:
                raise ValueError(f"{size} bytes, larger than {evtx.MAX_EVTX}; not read")
            fh, _runs, _unit = files.open_entry(session.volume, entry)

            def read_at(offset: int, length: int, fh=fh, size=size) -> bytes:
                if offset >= size:
                    return b""
                fh.seek(offset)
                return fh.read(min(length, size - offset))

            start = read_at(0, 128)
            if evt.is_evt(start):
                row["format"], row["read"] = "evt", "whole file"
                data = b"".join(files.stream(session.volume, session.disk, entry))
                first = last = None
                for rec in evt.read(data, told, evt.channel_of(path)):
                    if rec.recovered is not None:
                        continue        # outside the live range: not one of the log's records now
                    if first is None or rec.record < first.record:
                        first = rec
                    if last is None or rec.record > last.record:
                        last = rec
                for key, rec in (("oldest", first), ("newest", last)):
                    if rec is not None:
                        written = datetime.datetime.fromisoformat(rec.data["TimeWritten"])
                        row[key + "_record"] = rec.record
                        row[key + "_written"] = when(int(written.timestamp()) * 1_000_000_000)
                if row["oldest_written"] and row["newest_written"] and row["oldest_written"] > row["newest_written"]:
                    told.append("the oldest record by number was written after the newest: the records are not in "
                                "time order, so these two times do not bound the log's times")
                flags = struct.unpack_from("<I", data, 0x24)[0]
                row["next_record"], row["dirty"] = struct.unpack_from("<I", data, 0x18)[0], bool(flags & evt.DIRTY)
                if row["newest_record"] is not None and row["newest_record"] >= row["next_record"]:
                    told.append(f"next_record ({row['next_record']}) is the file header's and is stale: the log "
                                f"holds records up to {row['newest_record']}")
            else:
                row["format"], row["read"] = "evtx", "headers"
                got = evtx.record_range(read_at, size, told,
                                        lambda done, of: done and log(f"{cli._printable(path)}: {done} of {of} chunks"))
                for key in ("oldest", "newest"):
                    got[key + "_written"] = when(got[key + "_written"])
                row.update(got)
        except Exception as exc:
            unread += 1
            row["read"] = "not read"
            told.append(f"not read: {cli._printable(failed_because(exc))}")
        row["note"] = "; ".join(cli._printable(t) for t in told if t != evtx.DIRTY_NOTE) or None
        rows.append(row)
    result = Result("evtx", [(c, c.replace("_", " ")) for c in EVTX_RANGE_COLUMNS], rows, {})
    result.summary.update(files=len(rows), with_records=sum(r["oldest_record"] is not None for r in rows),
                          not_read=unread, dirty=sum(bool(r["dirty"]) for r in rows), ranges=True)
    result.notes.append(f"{len(rows)} event log file(s): each one's oldest and newest record, by number, with the "
                        f"time each was written (UTC); read from the logs' headers, no record decoded (.evt logs "
                        f"are read whole). A record number is the log's own count: a cleared log starts again, so "
                        f"the same number in two copies of a log is the same record only when its time is the same "
                        f"too. A log with no record has no numbers. Oldest and newest are by record number, not "
                        f"by time: where the clock was set back, a record between them can be the log's latest, "
                        f"and the row's note says when the oldest was written after the newest")
    backwards = sum(1 for r in rows if r["oldest_written"] and r["newest_written"]
                    and r["oldest_written"] > r["newest_written"])
    result.summary["written_out_of_order"] = backwards
    _audit_policies(session, result, {r["file"]: r["oldest_record"] is not None for r in rows if r["read"] != "not read"})
    if default and found:
        missing = []
    result.notes.extend(_ops.not_read_paths(session, missing))
    if not rows:
        norows.no_rows(result, norows.reasons_for(session, [
            Looked("event log files", missing=missing, places=places)]))
    other = norows.elsewhere(session, types.SimpleNamespace(path=not default), "event logs", EVTX_USUAL, found, EVTX_WIDE, EVTX_ENDS)
    if other:
        result.summary["elsewhere"] = len(other[0])
        result.notes.append(other[1])

    def as_csv(rows, _summary):
        yield _csv_line(EVTX_RANGE_COLUMNS)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in EVTX_RANGE_COLUMNS])

    result.renderers = {"csv": as_csv, "json": _jsonl}
    return result


def run_evtx(session, opts, log) -> Result:
    """Windows event log records (evtx.py; evt.py for Windows NT to XP and Server 2003's .evt): each file named, or
    under each folder named, record by record, filtered by event ID, provider and time as it is read; damaged chunks
    and records the file header does not account for are reported in the notes."""
    from .. import evt, evtx, files

    index = session.index
    ids = {int(i) for i in opts.ids or []}
    providers = {p.lower() for p in opts.providers or []}
    pairs = evtx_pairs(getattr(opts, "events", None))
    after, before = cli._when(opts.after), cli._when(opts.before)
    found, missing = {}, []
    default = not opts.path
    places = opts.path or [EVTX_DEFAULT, EVT_DEFAULT]
    for path in places:
        entries = index.lookup_all(path, case_insensitive=session.case_insensitive)
        if not entries:
            missing.append(path)
            continue
        entry = entries[0]          # a live entry before a deleted one at the same path
        if entry["kind"] == "dir":
            for row in index.walk(entry["path"]):
                if row["kind"] == "file" and not row["deleted"] and row["name"].lower().endswith((".evtx", ".evt")):
                    found.setdefault(row["path"], row)
        elif entry["kind"] == "file":
            found.setdefault(entry["path"], entry)
        else:
            missing.append(path)
    if getattr(opts, "ranges", False):
        if getattr(opts, "clock_corrected", False):
            raise SystemExit("--ranges gives one row per log, from its headers: it takes no --clock-corrected")
        return _evtx_ranges(session, found, missing, places, default, log)
    corrected = getattr(opts, "clock_corrected", False)
    if corrected and session.volume.fs_type != "ntfs":
        raise SystemExit("--clock-corrected reads the clock changes this Windows volume logged: an NTFS volume's")
    columns = EVTX_COLUMNS + (_ops.CORRECTED_COLUMNS if corrected else [])
    log(f"reading {len(found)} event log file(s)")
    problems, dirty, counts = [], [], {"files": len(found), "records": 0, "shown": 0, "recovered": 0,
                                              "linked_logons": 0, "linked_logons_unmatched": 0}
    other_time: list = [0]             # how many records have another time in their header, then the first of them
    no_time = [0]                      # as asked for, but for --after and --before: their time is not known
    by_event: Counter = Counter()      # (provider, event ID) -> records read
    clearings: Counter = Counter()     # (provider, 104 or 1102) -> records, uncapped by by_event's limit
    counts_over = [0]
    # each log file's own records, read and shown (the MCP server's round r1224: an XP case's three .evt files were
    # one total; which log held how many was asked); the files are those found, so as many as `files`
    per_file: list = []

    def rows():
        records = in_record_order()
        if getattr(opts, "sort", None) != "time":
            yield from (r for _, r in records)
            return
        held, size = [], 0
        for pair in records:
            held.append(pair)
            size += 256 + sum(len(v) for v in pair[1].values() if isinstance(v, str))
            if len(held) > _ops.MAX_SORTED_EVENTS or size > _ops.MAX_SORTED_BYTES:
                problems.append(f"more than {_ops.MAX_SORTED_EVENTS} records or {_ops.MAX_SORTED_BYTES >> 20} MiB of them "
                                f"shown: given in record order, not by time")
                yield from (r for _, r in held)
                yield from (r for _, r in records)
                return
        held.sort(key=lambda pair: (pair[0] is None, pair[0] or 0))
        yield from (r for _, r in held)

    def sources():
        """(name, records, problems told) of each log file, then of free space with --free."""
        for path, row in sorted(found.items()):
            if (row["size"] or 0) > evtx.MAX_EVTX:
                problems.append(f"{cli._printable(path)}: {row['size']} bytes, larger than {evtx.MAX_EVTX}; not read")
                continue
            try:
                data = b"".join(files.stream(session.volume, session.disk, row))
            except Exception as exc:
                problems.append(f"{cli._printable(path)}: not read: {cli._printable(failed_because(exc))}")
                continue
            told = []
            yield path, (evt.read(data, told, evt.channel_of(path)) if evt.is_evt(data) else evtx.read(data, told)), told
        if getattr(opts, "free", False):
            told = []
            yield "(free space)", _carved_evtx(session, told, log), told

    def in_record_order():
        """(time in ns, row) of each record shown, file by file in record order; the notes at the end."""
        for path, records, told in sources():
            adapters: list = []             # (ns, device) of this log's latest Tcpip 4201s, for Dhcp 1007's adapter
            own = {"file": path, "records": 0, "shown": 0}
            per_file.append(own)
            for rec, linked, part in evtx.with_linked_logon(records):
                counts["records"] += 1
                own["records"] += 1
                counts["recovered"] += rec.recovered is not None
                written = evtx.header_time(rec)
                if written is not None:
                    other_time[0] += 1
                    if len(other_time) <= 5:
                        other_time.append(f"{cli._printable(path)}: {rec.record}")
                pair = ((rec.provider or "")[:256], rec.event_id)
                if pair in by_event or len(by_event) < _ops.MAX_EVENT_PAIRS:
                    by_event[pair] += 1
                else:
                    counts_over[0] += 1
                # Log clearings in their own count, never crowded out by the pair cap: a log flooded with other
                # providers must not hide a clearing (the commit security review)
                if rec.event_id in (104, 1102):
                    who = pair[0] if pair[0].lower() in CLEARING_PROVIDERS or pair in clearings or \
                        len(clearings) < _ops.MAX_EVENT_PAIRS else "(other providers past the count)"
                    clearings[(who, rec.event_id)] += 1
                ns = None
                if getattr(rec.time_created, "ns", None) is not None:      # evtx.FileTime: every 100 ns of it
                    ns = rec.time_created.ns
                elif rec.time_created is not None:
                    delta = rec.time_created - cli._EPOCH
                    ns = (delta.days * 86400 + delta.seconds) * 1_000_000_000 + delta.microseconds * 1000
                key = ((rec.provider or "").lower(), rec.event_id)
                if key == ("tcpip", 4201) and ns is not None:        # kept before any filter: 1007 may be asked alone
                    device = evtx.tcpip_device(rec)
                    if device:
                        adapters.append((ns, device))
                        del adapters[:-MAX_ADAPTERS_KEPT]
                if ids and rec.event_id not in ids or providers and (rec.provider or "").lower() not in providers \
                        or pairs and ((rec.provider or "").lower(), rec.event_id) not in pairs:
                    continue
                if ns is None and (after is not None or before is not None):
                    no_time[0] += 1
                    continue
                if after is not None and ns < after or before is not None and ns >= before:
                    continue
                counts["shown"] += 1
                own["shown"] += 1
                counts["linked_logons"] += part is not None
                counts["linked_logons_unmatched"] += linked is not None and part is None
                decoded = evtx.decode(rec)
                if key == ("dhcp", 1007) and decoded and ns is not None:
                    decoded += _dhcp_adapter(adapters, ns)
                yield ns, {"file": path, "record": rec.record,
                           "time_created": cli._time_full(ns) if ns is not None else None,
                           "event_id": rec.event_id, "level": rec.level, "provider": rec.provider,
                           "channel": rec.channel, "computer": rec.computer, "user_sid": rec.user_sid,
                           "data": json.dumps(rec.data, separators=(",", ":"), ensure_ascii=False),
                           "decoded": decoded, **evtx.logon_fields(rec), "linked_logon": linked,
                           "chunk": rec.chunk,
                           "recovered": rec.recovered, "header_time": None if written is None else cli._time_full(written)}
            dirty.extend(path for t in told if t == evtx.DIRTY_NOTE)
            problems.extend(f"{cli._printable(path)}: {cli._printable(t)}" for t in told if t != evtx.DIRTY_NOTE)
        result.summary.update(counts, problems=len(problems), dirty=len(dirty), per_file=per_file)
        norows.no_time(result, no_time[0], "record(s)")
        if other_time[0]:
            result.summary["header_times_other"] = other_time[0]
            result.notes.append(f"{other_time[0]} of the records read have another time in their header than in the event (header_time), where "
                                f"Windows writes the same one in both: one of the two can have been changed, or the record came "
                                f"from another computer or another program. Which is right is not known from the record: "
                                f"{'; '.join(other_time[1:])}" + (f"; and {other_time[0] - 5} more" if other_time[0] > 5 else ""))
        # Event IDs mean something only with their provider (the cdexp MCP server's round 30: a Diagnosis-Scripted 104
        # was read as a log cleared, which 104 is only from the Eventlog provider)
        result.summary["events"] = [{"provider": p, "event_id": i, "records": n}
                                    for (p, i), n in by_event.most_common(50)]
        cleared = dict(clearings)
        if counts_over[0]:
            result.notes.append(f"more than {_ops.MAX_EVENT_PAIRS} (provider, event ID) pairs: {counts_over[0]} records "
                                f"of later pairs are not in summary.events (log clearings are counted apart)")
        real = sum(n for (p, _), n in cleared.items() if p.lower() in CLEARING_PROVIDERS)
        other = {pair: n for pair, n in cleared.items() if pair[0].lower() not in CLEARING_PROVIDERS}
        # Which records the check saw (the cdexp MCP server's round 31: with a provider filter, was it only those?)
        result.summary["clearings_checked"] = counts["records"]
        filtered = bool(ids or providers or pairs or after is not None or before is not None)
        seen = (f"among all {counts['records']} record(s) read, not only those shown (the clearing check comes before "
                f"--id, --provider, --after and --before)" if filtered else
                f"among the {counts['records']} record(s) read")
        if real:
            result.notes.append(f"{real} log clearing(s) recorded (event 104 or 1102 from the Eventlog provider), "
                                f"{seen}")
        elif filtered and counts["records"]:
            result.notes.append(f"no log clearing (event 104 or 1102 from the Eventlog provider) {seen}")
        if other:
            result.notes.append("event 104 or 1102 from other providers, which is not a log clearing (that is 104 and "
                                "1102 from Microsoft-Windows-Eventlog only): " + "; ".join(
                                    f"{cli._printable(p) or '(no provider)'} {i} x{n}" for (p, i), n in
                                    sorted(other.items())))
        if dirty:       # one note, not one per file: a live system's logs are all open (141 on one Windows 10 image)
            shown = ", ".join(cli._printable(p.rsplit("/", 1)[-1]) for p in dirty[:5])
            result.notes.append(f"{len(dirty)} file header(s) marked dirty: the logs were not closed cleanly (as a "
                                f"running system's are), so they may not count their newest chunks and records: "
                                f"{shown}" + (f" and {len(dirty) - 5} more" if len(dirty) > 5 else ""))
        if counts["linked_logons"]:
            result.notes.append(f"{counts['linked_logons']} of the logons (4624) shown are one of two records of the same "
                                f"logon: Windows can give one logon two sessions, one elevated and one not (an "
                                f"administrator's, for one), and logs each. linked_logon names the other; count such a pair as one logon")
        if counts["linked_logons_unmatched"]:
            result.notes.append(f"{counts['linked_logons_unmatched']} of the logons (4624) shown name another session that "
                                f"no record beside them matches (linked_logon gives its logon ID and no record): look for "
                                f"that logon ID before counting the two as one logon")
        result.notes.append(f"{counts['files']} event log file(s), {counts['records']} record(s) read, {counts['shown']} "
                            f"shown; times are UTC, to the 100 ns an .evtx holds (an .evt holds whole seconds); level 1 "
                            f"Critical, 2 Error, 3 Warning, 4 Information, 5 Verbose, 0 any (audits)")
        _audit_policies(session, result, {own["file"]: own["records"] for own in per_file})
        if default and found:      # one of the two places is expected to be missing: XP has no winevt, 10 no .evt
            missing.clear()
        result.notes.extend(_ops.not_read_paths(session, missing))
        result.notes.extend(problems)

    def as_csv(rows, _summary):
        yield _csv_line(columns)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in columns])

    result = Result("evtx", [(c, c.replace("_", " ")) for c in columns], [], {})
    result.rows = clock_corrected(session, rows(), ("time_created",), result, log, "the log") if corrected else rows()
    result.renderers = {"csv": as_csv, "json": _jsonl}
    return norows.explained(session, result, lambda: [
        Looked("event log files" + (", and free space" if getattr(opts, "free", False) else ""), len(found), problems,
               counts["records"], missing=missing, places=places, asked="the filters given")],
        beside=lambda: norows.elsewhere(session, opts, "event logs", EVTX_USUAL, found, EVTX_WIDE, EVTX_ENDS))


def _gap_words(ns: int) -> str:
    seconds = ns // 1_000_000_000
    if seconds < 120:
        return f"{seconds} s"
    if seconds < 7200:
        return f"{seconds // 60} min"
    if seconds < 172800:
        return f"{seconds // 3600} h"
    return f"{seconds // 86400} days"


def run_pcap(session, opts, log) -> Result:
    """Packet captures (pcap.py): each capture named, or under each folder named, or every one on the volume; one row
    per conversation (flow), then one per name found in it (DNS questions and answers, HTTP requests' Host, TLS
    server names), in packet order."""
    from .. import files, pcap

    index = session.index
    found, missing = {}, []

    def add(row):
        if row["kind"] == "file" and not row["deleted"] and row["name"].lower().endswith(PCAP_SUFFIXES):
            found.setdefault(row["path"], row)

    for path in opts.path or []:
        entries = index.lookup_all(path, case_insensitive=session.case_insensitive)
        if not entries:
            missing.append(path)
        elif entries[0]["kind"] == "dir":
            for row in index.walk(entries[0]["path"]):
                add(row)
        elif entries[0]["kind"] == "file":
            found.setdefault(entries[0]["path"], entries[0])
        else:
            missing.append(path)
    sniffed, unread = [], []        # unread: captures not read, or not whole, and files that may be captures
    if not opts.path:
        clause = " OR ".join("lower(name) LIKE ?" for _ in PCAP_SUFFIXES)
        for row in index.db.execute(f"SELECT * FROM entries WHERE deleted = 0 AND kind = 'file' AND ({clause}) "
                                    f"ORDER BY path LIMIT ?", (*[f"%{s}" for s in PCAP_SUFFIXES], _ops.MAX_PCAP_FILES + 1)):
            add(row)
        # A capture is often saved with no extension (the CFReDS Hacking Case's "interception"): files with none are
        # few (124 of 11,409 there, 988 of 80,101 on a Windows 7 PC), so their first four bytes are checked against
        # the pcap and pcapng signatures (the cdexp MCP server's round 28)
        candidates = index.db.execute("SELECT * FROM entries WHERE deleted = 0 AND kind = 'file' AND size >= 24 AND "
                                      "instr(name, '.') = 0 ORDER BY path LIMIT ?", (MAX_SNIFFED + 1,)).fetchall()
        log(f"checking the first bytes of {min(len(candidates), MAX_SNIFFED)} file(s) with no extension")
        for row in candidates[:MAX_SNIFFED]:
            try:
                head = next(files.stream(session.volume, session.disk, row, start=0, length=4), b"")[:4]
            except Exception as exc:
                unread.append(f"{cli._printable(row['path'])}, a file with no extension: its first bytes not read: "
                              f"{cli._printable(failed_because(exc))}")
                continue
            if head in pcap.SIGNATURES:
                found.setdefault(row["path"], row)
                sniffed.append(row["path"])
        if len(candidates) > MAX_SNIFFED:
            sniffed.append(None)
            unread.append(f"more than {MAX_SNIFFED} files with no extension: the rest were not checked")
    named = set(found) if opts.path else set()
    log(f"reading {len(found)} capture file(s)")
    problems, counts = [], {"files": 0, "packets": 0, "flows": 0, "names": 0, "not_captures": 0, "http_exchanges": 0,
                            "requests_with_bodies": 0}
    posted: list = []           # requests that carry a body (a form POST): named in a note
    agents: Counter = Counter()     # each User-Agent, by how many conversations sent it (the MCP server's round r1212:
                                    # one Windows CE agent repeated on every flow row; the capture's own answer wanted)
    by_kind: Counter = Counter()    # the rows given, by kind (the MCP server's round r1205, item 13: the summary said
    #                                 40 names, the rows showed 37 flows, and nothing said which rows the names were)

    def counted(row: dict) -> dict:
        by_kind[row["kind"]] += 1
        return row

    def ns_text(ns):
        return cli._time_full(ns) if ns is not None else None

    network_unread = [False]    # what Windows recorded of its networks was not given: no address is "not its own"
    own: dict | None = None     # this volume's Windows' adapter addresses -> what records them

    def volume_addresses() -> dict:
        """The addresses this volume's Windows recorded for its own adapters (current and earlier DHCP leases, static
        ones), from every SYSTEM hive: read once, when a capture is read."""
        nonlocal own
        if own is None:
            own = {}
            from .. import winsys

            try:
                with answered():
                    findings = winsys.find_network(session.volume, session.disk, index)
            except Exception as exc:
                findings = []
                if unanswered(exc):
                    network_unread[0] = True
            for finding in findings:
                for adapter in finding.get("adapters") or []:
                    named = adapter.get("description") or adapter.get("connection_name") or adapter.get("guid")
                    lists = [("", adapter.get("addresses")), (" (an earlier DHCP lease)",
                                                              adapter.get("earlier_dhcp_address"))]
                    lists += [(" (an earlier network's)", earlier.get("addresses"))
                              for earlier in adapter.get("earlier_networks") or []]
                    for how, addresses in lists:
                        for address in addresses or []:
                            if address and not address.startswith(("0.", "127.")) and address != "0.0.0.0":
                                own.setdefault(address, f"this volume's Windows recorded {address} for its adapter "
                                                        f"{cli._printable(str(named))}{how} ({finding['artifact']})")
        return own

    remembered: dict | None = None    # MAC -> what this volume's Windows remembered it as (a network's BSSID, gateway)

    def network_macs() -> dict:
        """The MAC addresses of the networks this volume's Windows remembered: XP's wireless networks' access points
        (WZC's BSSID) and later Windows' gateways (NetworkList's signatures), read once (the MCP server's round r1221,
        three runs: the capture's gateway MAC and the SpeedStream network's BSSID were matched by hand)."""
        nonlocal remembered
        if remembered is None:
            remembered = {}
            from .. import winsys

            try:
                with answered():
                    findings = winsys.find_network(session.volume, session.disk, index)
            except Exception as exc:
                findings = []
                if unanswered(exc):
                    network_unread[0] = True
            for finding in findings:
                for profile in finding.get("profiles") or []:
                    name = cli._printable(str(profile.get("name") or "(no name)"))
                    if profile.get("bssid"):
                        remembered.setdefault(profile["bssid"].lower(), (
                            f"the BSSID of the wireless network {name} this volume's Windows remembered "
                            f"({profile.get('source') or 'WZC'}): a home access point is often the gateway too, so a "
                            f"capture with it was likely made on that network"))
                    for signature in profile.get("signatures") or []:
                        if signature.get("gateway_mac"):
                            remembered.setdefault(signature["gateway_mac"].lower(), (
                                f"the gateway MAC of the network {name} this volume's Windows remembered "
                                f"(NetworkList): a capture with it was likely made on that network"))
        return remembered

    def known_macs(*macs) -> str | None:
        found = [f"{mac}: {network_macs()[mac.lower()]}" for mac in dict.fromkeys(m for m in macs if m)
                 if mac.lower() in network_macs()]
        return "; ".join(found) or None

    logged: dict | None = None  # address -> [time ns] of the System log's W32Time 35 naming it as this machine's

    def log_addresses() -> dict:
        """The addresses this volume's System log records as this machine's own: W32Time 35's local endpoint (XP's
        "time.windows.com (ntp.m|0x1|192.168.1.111:123->...)"), read once (the cdexp MCP server, after cff9188 found
        no adapter address on the Hacking Case laptop)."""
        nonlocal logged
        if logged is None:
            logged = {}
            from .. import evt, evtx

            for name in ("/WINDOWS/system32/config/SysEvent.Evt", "/Windows/System32/winevt/Logs/System.evtx"):
                for row in index.lookup_all(name, case_insensitive=True)[:1]:
                    try:
                        if row["kind"] != "file" or row["deleted"] or (row["size"] or 0) > evtx.MAX_EVTX:
                            continue
                        data = b"".join(files.stream(session.volume, session.disk, row))
                        records = evt.read(data, [], "System") if evt.is_evt(data) else evtx.read(data, [])
                        for rec in records:
                            if rec.event_id != 35 or (rec.provider or "").lower() not in (
                                    "w32time", "microsoft-windows-time-service"):
                                continue
                            values = rec.data.get("Data") if isinstance(rec.data, dict) else None
                            values = values if isinstance(values, list) else list((rec.data or {}).values())
                            for value in values:
                                peers = evtx.time_peers(str(value)) if isinstance(value, str) else None
                                if peers is None:
                                    continue
                                local = peers[3]
                                address = local[1:].partition("]")[0] if local.startswith("[") else \
                                    local.rpartition(":")[0] if local.count(":") == 1 else local
                                # capped in all, not per address: a crafted log can name any number of them
                                # (the commit security review)
                                if address and address not in ("0.0.0.0", "::") and rec.time_created is not None \
                                        and (address in logged or len(logged) < MAX_LOGGED_ADDRESSES) \
                                        and sum(map(len, logged.values())) < MAX_LOGGED_TIMES:
                                    logged.setdefault(address, []).append(
                                        int(rec.time_created.timestamp()) * 1_000_000_000)
                    except Exception as exc:
                        if unanswered(exc):
                            network_unread[0] = True
                        continue
            for times in logged.values():
                times.sort()
        return logged

    def nearest(times: list, at: int) -> int:
        """The time in a sorted list closest to `at`."""
        i = bisect.bisect_left(times, at)
        return min(times[max(0, i - 1):i + 1], key=lambda t: abs(t - at))

    def local_of(capture):
        """Address -> why it is the capturing machine's (or this volume's machine's), for one capture."""
        known = {}
        for interface in capture.interfaces:
            what = f"the capture's own record of its interface{' ' + cli._printable(interface['name']) if interface['name'] else ''} (pcapng)"
            for address in interface["addresses"]:
                known.setdefault(address, what)
            if interface["mac"]:
                known.setdefault(interface["mac"], what)
        for address, why in volume_addresses().items():
            known.setdefault(address, why)
        starts = [f.first for f in capture.flows.values() if f.first is not None]
        begins = min(starts) if starts else None
        for address, times in log_addresses().items():
            if address in known:
                continue
            when = nearest(times, begins) if begins is not None else times[0]
            gap = "" if begins is None else (
                f"; the capture begins {_gap_words(abs(begins - when))} {'after' if begins >= when else 'before'} that, "
                f"and an address (a DHCP lease) can change between")
            known[address] = (f"this volume's System log recorded {address} as this machine's address when it reached "
                              f"its time source (W32Time 35, {cli._time_full(when)}){gap}")
        return known

    def sides(known, source, destination, source_mac=None, destination_mac=None):
        """(local_side, local_from) of a row."""
        at_source = known.get(source) or (known.get(source_mac) if source_mac else None)
        at_destination = known.get(destination) or (known.get(destination_mac) if destination_mac else None)
        if at_source and at_destination:
            return "both", at_source
        if at_source:
            return "source", at_source
        if at_destination:
            return "destination", at_destination
        return None, (f"what this volume's Windows recorded of its own addresses: {NOT_READ}" if network_unread[0]
                      else None)

    def rows():
        for path, row in sorted(found.items())[:_ops.MAX_PCAP_FILES]:
            try:
                capture, names = pcap.read(files.stream(session.volume, session.disk, row))
            except pcap.PcapError as exc:
                if path in named or not path.lower().endswith((".cap", ".dmp")):
                    problems.append(f"{cli._printable(path)}: {exc}")
                if path in named or not str(exc).startswith(("not a pcap", "empty")):
                    unread.append(f"{cli._printable(path)}: {exc}")
                counts["not_captures"] += 1
                continue
            except Exception as exc:
                problems.append(f"{cli._printable(path)}: not read: {cli._printable(failed_because(exc))}")
                unread.append(problems[-1])
                continue
            counts["files"] += 1
            counts["packets"] += capture.packets
            counts["flows"] += len(capture.flows)
            counts["names"] += len(names)
            known = local_of(capture)
            marked = 0
            for flow in sorted(capture.flows.values(), key=lambda f: (f.first is None, f.first or 0)):
                side, why = sides(known, flow.a, flow.b, flow.a_mac, flow.b_mac)
                marked += side is not None
                agents.update(flow.user_agents)
                yield counted({"local_side": side, "local_from": why, "file": path, "kind": "flow", "first": ns_text(flow.first), "last": ns_text(flow.last),
                       "protocol": flow.protocol, "source": flow.a, "source_port": flow.a_port, "destination": flow.b,
                       "destination_port": flow.b_port, "packets": flow.packets, "bytes": flow.bytes, "name": None,
                       "detail": None, "source_mac": flow.a_mac, "destination_mac": flow.b_mac,
                       "user_agents": "; ".join(flow.user_agents) or None, "http": None, "request": None,
                       "status": None, "mac_known_as": known_macs(flow.a_mac, flow.b_mac)})
            try:
                exchanges = pcap.http_exchanges(capture)
            except Exception as exc:          # never at the cost of the capture's other rows
                exchanges = []
                problems.append(f"{cli._printable(path)}: HTTP exchanges not read: {type(exc).__name__}")
            # An exchange row carries its request (line, host, agent) and the bodies: the request's own row is left
            # out where one does, so a POST is not listed twice (the cdexp MCP server's round 32)
            covered = Counter((client, server, line.split(" -> ", 1)[0]) for _, client, server, _, line, _, _ in exchanges)
            for when, kind, source, destination, name, detail, agent in names:
                if kind == "http request" and covered[(source, destination, detail)] > 0:
                    covered[(source, destination, detail)] -= 1
                    counts["requests_in_exchanges"] = counts.get("requests_in_exchanges", 0) + 1
                    continue
                (src, _, sport), (dst, _, dport) = source.rpartition(":"), destination.rpartition(":")
                side, why = sides(known, src, dst)
                yield counted({"local_side": side, "local_from": why, "file": path, "kind": kind, "first": ns_text(when), "last": None,
                       "protocol": "UDP" if kind.startswith("dns") else "TCP", "source": src,
                       "source_port": int(sport), "destination": dst, "destination_port": int(dport),
                       "packets": None, "bytes": None, "name": name, "detail": detail, "source_mac": None,
                       "destination_mac": None, "user_agents": agent, "http": None,
                       # an HTTP request's own METHOD path, in a column of its own (the cdexp MCP server's round 31)
                       "request": detail if kind == "http request" else None, "status": None, "mac_known_as": None})
            counts["http_exchanges"] = counts.get("http_exchanges", 0) + len(exchanges)
            for when, client, server, host, line, agent, bodies in exchanges:
                if bodies["request"].get("size") and len(posted) < 50:
                    posted.append(f"{cli._printable(host) or server} {cli._printable(line.split(' -> ')[0])} "
                                  f"({bodies['request']['size']} bytes"
                                  + (f", {bodies['request']['type']}" if bodies["request"].get("type") else "") + ")")
                counts["requests_with_bodies"] = counts.get("requests_with_bodies", 0) + bool(
                    bodies["request"].get("size"))
                (src, _, sport), (dst, _, dport) = client.rpartition(":"), server.rpartition(":")
                side, why = sides(known, src, dst)
                yield counted({"local_side": side, "local_from": why, "file": path, "kind": "http exchange", "first": ns_text(when), "last": None,
                       "protocol": "TCP", "source": src, "source_port": int(sport), "destination": dst,
                       "destination_port": int(dport), "packets": None, "bytes": None, "name": host, "detail": line,
                       "source_mac": None, "destination_mac": None, "user_agents": agent,
                       "http": json.dumps(bodies, separators=(",", ":"), ensure_ascii=False),
                       "request": line.split(" -> ", 1)[0],
                       "status": (line.split(" -> ", 1) + [None])[1] if not line.endswith("(no response captured)")
                       else None, "mac_known_as": None})
            told = [f"{capture.format}; link types {', '.join(map(str, sorted(capture.link_types)))}"]
            counts["flows_local"] = counts.get("flows_local", 0) + marked
            told.append(f"{marked} of {len(capture.flows)} conversations have an end that is this machine's"
                        if marked else "no conversation has an address the capture or this volume records as its "
                                       "own: the capturing machine's addresses are not known (it may have captured "
                                       "other machines' traffic, or been another machine)")
            if not marked:
                # this machine's own address near the capture, in none of its conversations: said outright (the
                # Hacking Case's interception: 192.168.1.111 11 min before, the capture all 192.168.254.x)
                starts = [f.first for f in capture.flows.values() if f.first is not None]
                begins = min(starts) if starts else None
                near = [(abs(t - begins), t, address) for address, times in log_addresses().items()
                        for t in [nearest(times, begins)]] if starts else []
                if near:
                    gap, when, address = min(near)
                    told.append(f"this volume's System log recorded {address} as this machine's address at "
                                f"{cli._time_full(when)} (W32Time 35), {_gap_words(gap)} "
                                f"{'before' if when <= min(starts) else 'after'} the capture begins, and no "
                                f"conversation in it has that address: the capture holds other machines' traffic, "
                                f"unless the address changed in between")
            unread.extend(f"{cli._printable(path)}: {p}" for p in capture.problems)
            if capture.undecoded:
                unread.append(f"{cli._printable(path)}: {capture.undecoded} of {capture.packets} packets not decoded")
                told.append(f"{capture.undecoded} of {capture.packets} packets not decoded (a link or network "
                            f"layer not read)")
            if capture.flows_left_out:
                told.append(f"{capture.flows_left_out} packets in conversations past the first {pcap.MAX_FLOWS}: "
                            f"counted, not listed")
            if len(names) >= pcap.MAX_NAMES:
                told.append(f"names past the first {pcap.MAX_NAMES} not listed")
            problems.append(f"{cli._printable(path)}: " + "; ".join(told + capture.problems))
        result.summary.update(counts)
        result.summary["rows_by_kind"] = dict(sorted(by_kind.items()))
        result.summary["user_agents"] = [{"agent": agent, "flows": n}
                                         for agent, n in agents.most_common(MAX_PCAP_AGENTS)]
        if len(agents) > MAX_PCAP_AGENTS:
            problems.append(f"{len(agents)} distinct User-Agents: the {MAX_PCAP_AGENTS} sent by most conversations "
                            f"are in the summary")
        if len(found) > _ops.MAX_PCAP_FILES:
            unread.append(f"more than {_ops.MAX_PCAP_FILES} files named as captures: the rest not read")
            problems.append(f"more than {_ops.MAX_PCAP_FILES} capture files: the first {_ops.MAX_PCAP_FILES} by path read")
        result.notes.append(f"{counts['files']} capture(s), {counts['packets']} packets, {counts['flows']} "
                            f"conversation(s), {counts['names']} name(s), {counts['http_exchanges']} HTTP "
                            f"exchange(s); times are UTC as the capture recorded them; source is the side that sent a "
                            f"conversation's first packet in the capture (usually, not always, the side that opened it); names come from single packets. HTTP exchanges are "
                            f"reassembled from their TCP segments (in sequence order, each byte once, stopping at a "
                            f"gap): `http` gives each body's size, SHA-256 (gzip and deflate undone), type and, for "
                            f"text, its first {pcap.PREVIEW} characters; complete false where the capture lacks part "
                            f"of it. local_side says which end has an address recorded for the capturing machine, or this volume's machine, "
                            f"and local_from why: the capture's own record of its interface (pcapng), or an address "
                            f"this volume's Windows recorded for an adapter (current, or an earlier lease: an address "
                            f"can have been another machine's at another time). It is never guessed from which address "
                            f"is busiest: a capture can hold only other machines' traffic")
        if by_kind:
            result.notes.append("rows by kind: " + ", ".join(f"{n} {kind}" for kind, n in sorted(by_kind.items()))
                                + "; the names are the rows of every kind but flow and http exchange"
                                + (f", less {counts['requests_in_exchanges']} http request(s) kept in their exchange "
                                   f"rows" if counts.get("requests_in_exchanges") else ""))
        if counts.get("requests_in_exchanges"):
            result.notes.append(f"{counts['requests_in_exchanges']} HTTP request row(s) left out: their exchange rows "
                                f"carry them (request, host, agent) with the bodies; an http request row is kept only "
                                f"where no exchange was reassembled for it")
        if posted:
            # The cdexp MCP server's round 30: an agent that left out the http column never saw the Hotmail compose
            # POST; a note names the requests that carry a body, so it is seen whatever columns are shown
            result.notes.append(f"{counts['requests_with_bodies']} request(s) carry a body, which their http "
                                f"exchange row's `http` column gives (request preview): " + "; ".join(posted)
                                + (" ..." if counts["requests_with_bodies"] > len(posted) else ""))
        if sniffed and sniffed[-1] is None:
            result.notes.append(f"more than {MAX_SNIFFED} files with no extension: the first {MAX_SNIFFED} by path "
                                f"were checked for a capture's signature")
        if any(sniffed):
            result.notes.append("found by their contents, with no extension: " + ", ".join(
                cli._printable(p) for p in sniffed if p))
        result.notes.extend(_ops.not_read_paths(session, missing))
        result.notes.extend(problems)

    def as_csv(rows, _summary):
        yield _csv_line(PCAP_COLUMNS)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in PCAP_COLUMNS])

    result = Result("pcap", [(c, c.replace("_", " ")) for c in PCAP_COLUMNS], [], {})
    result.rows = rows()
    result.renderers = {"csv": as_csv, "json": _jsonl}
    return norows.explained(session, result, lambda: [
        Looked("packet captures", counts["files"], unread, missing=missing, places=opts.path or None)])


def _zone_history_of(session) -> list | None:
    """The zones the System log's daily uptime events name, as runs (timezone.zone_history), for converting a
    Windows local time with the zone in force when it was written; None where there is none to read."""
    from .. import timezone

    from .. import zoneofrecord

    try:
        rows, _ = timezone.system_hives(session.index)
        system = rows[0]["path"] if rows else None
        history = timezone.zone_history(session.volume, session.disk, session.index, system) if system else None
    except Exception:
        return None
    # each zone with its daylight-saving rules, as this installation defines it: the uptime events give only its
    # standard bias, an hour off for a time in summer
    try:
        zones = timezone._zone_list(session.volume, session.disk, session.index, system) if history else None
    except Exception:
        zones = None
    made: dict = {}
    for run in history or ():
        if run["zone"] not in made:
            found = timezone.named_zone(session.volume, session.disk, session.index, system, run["zone"], zones) \
                if zones else None
            made[run["zone"]] = zoneofrecord.from_finding(found, "this installation's definition") if found else None
        run["rules"] = made[run["zone"]]
    return history


def _local_to_utc(local_ns: int, zone, history) -> tuple[int | None, str]:
    """A Windows local time put on UTC, and the words for how: by the zone the System log names for then (its uptime
    events, a day either side), else by the zone of record, saying it is today's where the log names none for then.
    Today's zone alone put a WebCache entry written under Pacific time 7 hours off on a volume set to UTC since (the
    MCP server's round r1218)."""
    from .. import browsers, zoneofrecord

    best = None
    for run in history or ():
        if run.get("out_of_order") or run.get("first") is None or run.get("last") is None:
            continue           # stamped by a clock set back since: not where it falls in time
        # by the zone's own rules where the installation defines it (summer time included), else its logged bias
        rules = run.get("rules")
        utc = zoneofrecord.wall_to_utc_ns(local_ns, rules) if rules is not None else None
        utc = local_ns - run["offset"] * 60_000_000_000 if utc is None else utc
        if run["first"] - HISTORY_REACH_NS <= utc <= run["last"] + HISTORY_REACH_NS:
            gap = 0 if run["first"] <= utc <= run["last"] else min(abs(utc - run["first"]), abs(utc - run["last"]))
            if best is None or gap < best[0]:
                best = (gap, run, utc)
    if best is not None:
        _, run, utc = best
        minutes = round((local_ns - utc) / 60e9)
        offset = f"{'+' if minutes >= 0 else '-'}{abs(minutes) // 60:02}:{abs(minutes) % 60:02}"
        # Windows names a zone by its standard time, and "Pacific Standard Time (UTC-07:00" read as a mistake (the MCP
        # server's evaluation, 2026-12-24)
        summer = " in daylight saving time" if minutes != run["offset"] else ""
        return utc, (f"the zone the System log names for then, {run['zone']} (UTC{offset}{summer}; its uptime events from "
                     f"{browsers.iso_ns(run['first'])} to {browsers.iso_ns(run['last'])})")
    if zone is None:
        return None, ""
    utc = zoneofrecord.wall_to_utc_ns(local_ns, zone)
    today = "; the System log names no zone for then, so it may not be the one in force" if history else ""
    return utc, f"the zone of record, {zone.label} ({zone.source}{today})"


def _state_in_utc(event, zone, history=None) -> None:
    """A local time inside an event's `state` (WebCache's daily and weekly containers keep ModifiedTime so), beside
    rows whose state is in UTC, read as two events or as noise (the cdexp MCP server's round r1113). Its UTC is said
    with it, by the zone in force then where the System log names one (_local_to_utc), and that it is not where no
    zone is known. Once for an event."""
    from .. import browsers

    if getattr(event, "state_local_ns", None) is None or not event.state or "; = " in event.state:
        return
    stated, how = _local_to_utc(event.state_local_ns, zone, history)
    if stated is not None and getattr(event, "modified_ns", None) is None:
        event.modified_ns = stated      # an MSHist container's visit in UTC: matched with History's copy of it
    if stated is None:
        event.state += "; = no UTC given: the volume has no zone of record to put that local time on"
    else:
        event.state += f"; = {browsers.iso_ns(stated)} in UTC, by {how}"


def _ese_logs_beside(session, path: str) -> str:
    """What a WebCache not shut down cleanly may lack: its transaction logs beside it, how many and when the newest
    was written (changes up to then can be in them, not in the database). The note only said its newest changes may
    be missing, and a reader could not tell how much (the MCP server's round r1216)."""
    folder = path.rsplit("/", 1)[0]
    # asked of the index by name, with no cap, deleted ones too: a page of the folder could miss them in a folder of
    # many files, and a deleted log was then called absent (our commit security review)
    found = [r for r in session.index.db.execute(
        "SELECT * FROM entries WHERE parent_path = ? AND kind = 'file' AND name LIKE 'V01%.log'", (folder,))
        if re.fullmatch(r"(?i)V01[0-9A-F]*\.log", r["name"] or "")]
    logs = [r for r in found if not r["deleted"]]
    gone = len(found) - len(logs)
    also = f"; {gone} deleted one(s) listed there too" if gone else ""
    if not logs:
        return (f"no transaction log (V01*.log) beside it in the index{also}: its changes since the last checkpoint "
                f"are not read")
    newest = max(logs, key=lambda r: r["mtime"] or 0)
    size = sum(r["size"] or 0 for r in logs)
    when = cli._time_full(newest["mtime"]) if newest["mtime"] else "no time"
    return (f"its {len(logs)} transaction log(s) beside it (V01*.log, {size} bytes), not read: the changes in them, "
            f"up to the newest's last write ({cli._printable(newest['name'])}, {when}), may be missing from these rows"
            f"{also}")


def _microseconds(ns) -> str | None:
    """A browser's time as printed: microseconds; one outside the years Python reads as _time_full says it."""
    if ns is None:
        return None
    text = cli._time_full(ns, nine=True)
    return text[:-4] + "Z" if text.endswith("Z") else text


MAX_ELSEWHERE = 200         # files named History whose first bytes are read, to tell a database from a text


def _databases(session, rows) -> tuple[list[str], int]:
    """The paths of those of these files that are SQLite databases, and how many were not looked at: too many, or not read."""
    from .. import files

    found, unasked = [], max(0, len(rows) - MAX_ELSEWHERE)
    for row in rows[:MAX_ELSEWHERE]:
        try:
            start = b"".join(files.stream(session.volume, session.disk, row, length=16))[:16]
        except Exception:       # noqa: BLE001 - counted: a note is all that comes of it
            unasked += 1
            continue
        if start == b"SQLite format 3\0":
            found.append(row["path"])
    return found, unasked


def _in_a_profile(index, row) -> bool:
    """Whether a file named History is in the profile of a Chromium browser, by two of the files that each has beside it."""
    return index.db.execute("SELECT COUNT(DISTINCT lower(name)) FROM entries WHERE parent_path = ? AND deleted = 0 AND kind = 'file' AND "
                            "name COLLATE NOCASE IN ('Preferences', 'Favicons', 'Web Data', 'Login Data', 'Top Sites')", (row["parent_path"],)).fetchone()[0] >= 2


MAX_COPY_KEYS = 2_000_000       # events of profiles with older copies that are held to compare (an int and a path's reference each)


def run_browser_history(session, opts, log) -> Result:
    """Browser history (browsers.py): the visits, searches and downloads of every Chromium, Firefox and Safari
    history database, Internet Explorer WebCacheV01.dat and IE5 History.IE5 index.dat the index has (or those named, or under the folders
    named), each SQLite database with its write-ahead log applied in memory; filtered by kind and time as read."""
    from .. import browsers, files, tabs, websearch

    index = session.index
    kinds = set(opts.kinds or browsers.KINDS)
    after, before = cli._when(opts.after), cli._when(opts.before)
    found, missing, deleted, other_index = {}, [], 0, 0
    elsewhere: list = []        # files named as a history is, at places that are no browser's known here

    def candidate(row) -> bool:
        return row["kind"] == "file" and (row["name"].lower() in {n.lower() for n in browsers.NAMES} or tabs.is_session(row["path"])) and \
            (row["name"].lower() not in ("index.dat", "history.sqlite") or browsers.browser_of(row["path"]) is not None)

    if opts.path:
        for path in opts.path:
            entries = index.lookup_all(path, case_insensitive=session.case_insensitive)
            if not entries:
                missing.append(path)
                continue
            entry = entries[0]      # a live entry before a deleted one at the same path
            if entry["kind"] == "dir":
                for row in index.walk(entry["path"]):
                    if candidate(row) and not row["deleted"]:
                        found.setdefault(row["path"], row)
            elif entry["kind"] == "file":
                found.setdefault(entry["path"], entry)
            else:
                missing.append(path)
    else:
        for row in index.db.execute("SELECT * FROM entries WHERE kind = 'file' AND name COLLATE NOCASE IN "
                                    "('History', 'places.sqlite', 'History.db', 'WebCacheV01.dat', 'index.dat', 'history.sqlite', "
                                    "'sessionstore.jsonlz4', 'recovery.jsonlz4', 'recovery.baklz4', 'previous.jsonlz4', 'browser-sidebar-page-states.json', "
                                    "'SafariTabs.db', 'CloudTabs.db', 'BrowserState.db', 'RecentlyClosedTabs.plist', 'LastSession.plist') OR kind = 'file' AND name LIKE 'upgrade.jsonlz4-%' OR kind = 'file' AND name COLLATE NOCASE IN "
                                    "('Current Session', 'Last Session', 'Current Tabs', 'Last Tabs') OR kind = 'file' AND (name LIKE 'Session_%' OR name LIKE 'Tabs_%' OR name LIKE 'Apps_%')"):
            if browsers.browser_of(row["path"]) is None and not (row["name"].lower() == "history" and _in_a_profile(index, row) or
                                                                 tabs.CHROMIUM.search(row["path"]) and _in_a_profile(index, {"parent_path": tabs.profile_of(row["path"])})):
                other_index += row["name"].lower() == "index.dat" and not row["deleted"]
                if row["name"].lower() in ("history", "history.db") and not row["deleted"] and (row["size"] or 0) >= 512:
                    elsewhere.append(row)
                continue
            if row["deleted"]:
                deleted += 1
                continue
            found.setdefault(row["path"], row)
    named = [p.strip("/").casefold() for p in opts.path or ()]
    tors, more_tors, tor_error = [], False, None
    try:
        tors, more_tors = browsers.tor_browsers(index, None if not named else lambda path: any(
            not n or (path.strip("/").casefold() + "/").startswith(n + "/") for n in named))
    except Exception as exc:            # what they say is an extra: the histories are read whatever it does
        tor_error = f"Tor Browser folders were not looked for: {type(exc).__name__}: {cli._printable(failed_because(exc))}"
    log(f"reading {len(found)} browser history database(s)")
    problems, counts = [], {"databases": len(found), "events": 0, "shown": 0, "wal_applied": 0}
    no_time = [0]                      # events that --after and --before leave out as their time is not known
    unread: list = []           # of the problems, those that leave something unread

    def read(path, limit):
        rows = [r for r in index.lookup_all(path, case_insensitive=session.case_insensitive)
                if r["kind"] == "file" and not r["deleted"]]
        if not rows:
            return None
        if (rows[0]["size"] or 0) > limit:
            raise ValueError(f"{rows[0]['size']} bytes, larger than {limit}")
        return b"".join(files.stream(session.volume, session.disk, rows[0]))

    zone, history, local_only = ..., ..., {"converted": 0, "left": 0}
    offsets: Counter = Counter()        # the UTC offsets applied to local-only times, "+HH:MM" -> events

    def localised(events):
        """Visits with only a local time (a weekly MSHist file's) put on UTC with the zone of record, then the events
        sorted again by time."""
        nonlocal zone, history
        if zone is ...:
            try:
                zone = session.zone()
            except Exception:
                zone = None
        if history is ... and any(getattr(e, "state_local_ns", None) is not None or
                                  (e.time_ns is None and e.local_ns is not None) for e in events):
            history = _zone_history_of(session)     # read once, and only where a local time needs it
        for e in events:
            _state_in_utc(e, zone, None if history is ... else history)
            if e.time_ns is not None or e.local_ns is None:
                continue
            utc, how = _local_to_utc(e.local_ns, zone, None if history is ... else history)
            if utc is None:
                local_only["left"] += 1
                continue
            e.time_ns = utc
            # The offset applied, said outright (the cdexp MCP server's round 31): local time less UTC
            minutes = round((e.local_ns - utc) / 60e9)
            offset = f"{'+' if minutes >= 0 else '-'}{abs(minutes) // 60:02}:{abs(minutes) % 60:02}"
            offsets[offset] += 1
            e.state = "; ".join(filter(None, [e.state, f"time: that local time on {how}, UTC{offset} then"]))
            local_only["converted"] += 1
        events.sort(key=lambda e: (e.time_ns is None, e.time_ns or 0))

    once = bool(getattr(opts, "search_once", False))
    # each IE visit once: the copies marked same_as left out, counted (the MCP server's round r1216: no switch for it)
    visits_once = bool(getattr(opts, "visits_once", False))
    # visits to advertising and measuring hosts left out when asked, each domain's counted; never a search or a download
    no_ad_hosts = bool(getattr(opts, "no_ad_hosts", False))
    ad_hosts: Counter = Counter()
    merged = {"searches": 0, "kept": 0, "copies": 0, "copies_out": 0}
    # one row for each search made, unless every URL's is asked for (or search_once's one per terms)
    by_search = not once and not getattr(opts, "search_urls", False)
    search_rows = {"read": 0, "given": 0, "past": 0}
    ie_seen: dict = {}      # IE5 index.dat events by (user, kind, URL, second): [(time, the database that listed it)]
    duplicates = Counter()
    in_profile, older, past_copies, only_there, only_copied, left_as_copies = Table(MAX_COPY_KEYS), Counter(), [0], {}, {}, [0]       # see SNAPSHOT in browsers.py

    url_kinds: collections.Counter = collections.Counter()
    ai_services: collections.Counter = collections.Counter()
    sources: collections.Counter = collections.Counter()        # a number that is not known is counted under one name: a crafted file can hold any number of them
    devices = Table(_ops.MAX_ACCOUNTS_COUNTED)
    visited, whole_histories = Table(MAX_COPY_KEYS), set()      # the pages that the histories beside session files have; the profiles whose history was read whole
    open_pages = [0, 0]     # the pages of tabs; of them, those that the history of the profile does not have
    used = [0, 0]           # Firefox's times on a page; of them, those of a page with no visit
    accounts: dict = {}      # (host, parameter, value in lower case) -> [as first seen, rows, first ns, last ns]
    past_accounts = [0]

    def count_accounts(named, e):
        for name, value in named:
            key = (browsers.host_of(e.url), name, value.lower())
            got = accounts.get(key)
            if got is None:
                if len(accounts) >= _ops.MAX_ACCOUNTS_COUNTED:
                    past_accounts[0] += 1
                    continue
                got = accounts[key] = [value, 0, None, None]
            got[1] += 1
            if e.time_ns is not None:
                got[2] = e.time_ns if got[2] is None else min(got[2], e.time_ns)
                got[3] = e.time_ns if got[3] is None else max(got[3], e.time_ns)

    def rows():
        # XP's History.IE5 keeps a visit in its main index.dat and in a daily (and later a weekly) MSHist file: the main
        # file first, so the copies in the others are the ones marked (the cdexp MCP server's eval runs of 2026-11-04)
        # then the other index.dat files, so that one search's rows in several of them are known before it is given
        # and an older copy of a profile's history after that history, the newest first
        def order(item):
            low = item[0].lower()
            if copy := browsers.snapshot_of(item[0]):
                return 3, tuple(-int(part[:9] or 0) for part in copy[1].split(".")), item[0]
            if tabs.is_session(item[0]):            # after the history of its profile, the newest first
                return 5, (tabs.rank(item[0]),), item[0]
            if browsers.copied_by(item[0]):             # after every history that it can be a copy of
                return 4, (), item[0]
            return 0 if low.endswith("/history.ie5/index.dat") else 1 if low.endswith("/index.dat") else 2, (), item[0]

        def seen_in(e, path) -> bool | None:
            """Whether the history of the same profile has a visit of a tab's page. None: not known, or a page that is put in no history."""
            profile = tabs.profile_of(path).lower()
            if e.kind != "tab" or profile not in whole_histories or browsers.url_kind(e.url) != "web":
                return None
            found = hash((profile, e.url)) in visited
            return None if visited.full and not found else found

        def given(e, browser, path, same_as, search=None):
            """An event's row; `search`: the search it is the first row of."""
            counts["shown"] += 1
            named = browsers.url_accounts(e.url)
            if named and not same_as and e.kind not in ("search", "use"):        # a search's URL is its visit's, counted there
                count_accounts(named, e)
            points_at = browsers.url_kind(e.url)
            if points_at:
                url_kinds[points_at] += 1
            service = browsers.ai_site(e.url)
            if service and not same_as:
                ai_services[service] += 1
            seen = seen_in(e, path)
            if e.kind == "tab" and not same_as:
                open_pages[0] += 1
                open_pages[1] += seen is False
            if e.kind == "use":
                used[0] += 1
                used[1] += e.state == browsers.NO_VISIT
            if e.visit_source and not same_as and e.kind == "visit":
                sources[e.visit_source if e.visit_source in browsers.KNOWN_SOURCES else "another value, which cdexp does not know"] += 1
                if e.from_device:
                    devices.put(e.from_device, True)
            if search is not None:
                search_rows["given"] += 1
            return {"browser": browser, "user": e.user or browsers.user_of(path),
                    "profile": tabs.profile_of(path).rsplit("/", 1)[-1], "database": path, "kind": e.kind,
                    "time": _microseconds(e.time_ns),
                    "url": e.url, "host": browsers.host_of(e.url), "title": e.title,
                    "search_terms": e.search_terms,
                    "search_engine": websearch.engine_of(e.url) if e.kind == "search" else None,
                    "search_from": e.search_from, "visit_count": e.visit_count,
                    "typed": e.typed, "transition": e.transition, "visit_id": e.visit_id,
                    "from_visit": e.from_visit, "download_path": e.download_path,
                    "received_bytes": e.received_bytes, "total_bytes": e.total_bytes,
                    "state": e.state if search is None else websearch.state_of(search),
                    "end_time": _microseconds(e.end_ns),
                    "referrer": e.referrer, "mime_type": e.mime_type, "same_as": same_as,
                    "times_seen": e.times_seen if search is None else search.visits,
                    "last_time": _microseconds(e.last_ns if search is None else search.last_ns),
                    "search_url_count": None if search is None else len(search.urls),
                    "search_copies": None if search is None else search.copies,
                    "url_accounts": " | ".join(
                        f"{name}={value}".replace("|", "%7C") for name, value in named) or None,       # one is never two
                    "url_kind": points_at, "ai_service": service,
                    "older_copy": (browsers.snapshot_of(path) or (None, None))[1], "driven_by": browsers.driven_by(path),
                    "visit_source": e.visit_source, "from_device": e.from_device, "conversation": e.conversation,
                    "copied_by": browsers.copied_by(path), "seconds_open": e.seconds_open, "seconds_viewed": e.seconds_viewed,
                    "key_presses": e.key_presses, "seconds_typing": e.seconds_typing, "seconds_scrolling": e.seconds_scrolling, "in_history": seen}

        ie_searches = Capped(websearch.MAX_SEARCHES_HELD)      # index.dat's, whose files are read one by one

        def ie_given():
            """The searches of the index.dat files read so far, once all of them have been."""
            nonlocal ie_searches
            groups, _ = websearch.searches(ie_searches.items)
            ie_searches = Capped(websearch.MAX_SEARCHES_HELD)
            for search in groups:
                yield given(search.first.event, *search.first.source, search.first.same_as, search)

        # the accounts whose history a program copied; None: its folder names no account, so it can be anyone's
        copied_of = {browsers.user_of(path) for path in found if browsers.copied_by(path)}
        with_tabs = {tabs.profile_of(path).lower() for path in found if tabs.is_session(path)} if "tab" in kinds else set()
        copied = {copy[0].lower() for path in found if (copy := browsers.snapshot_of(path))}
        for path, row in sorted(found.items(), key=order):
            told = []
            try:
                limit = tabs.MAX_SESSION if tabs.is_session(path) and not path.lower().endswith(".db") else browsers.MAX_DATABASE
                if (row["size"] or 0) > limit:
                    raise ValueError(f"{row['size']} bytes, larger than {limit}")
                data = b"".join(files.stream(session.volume, session.disk, row))
                wal = read(path + "-wal", browsers.MAX_DATABASE)
            except Exception as exc:
                problems.append(f"{cli._printable(path)}: not read: {cli._printable(failed_because(exc))}")
                unread.append(problems[-1])
                continue
            try:
                of_tabs = tabs.profile_of(path).lower() in with_tabs
                kind, events = browsers.read(data, wal, told, kinds | {"visit"} if of_tabs else kinds, path)
                if of_tabs and kind in ("firefox", "chromium"):           # its visits, asked for or not, to say which pages of its tabs it has
                    if not norows.trouble_of(told):
                        whole_histories.add(tabs.profile_of(path).lower())
                    for e in events:
                        if e.kind == "visit":
                            visited.put(hash((tabs.profile_of(path).lower(), e.url)), True)
                if of_tabs:
                    events = [e for e in events if e.kind in kinds]
            except Exception as exc:      # browsers.read notes what it can't read; this is a last resort
                problems.append(f"{cli._printable(path)}: not read: {cli._printable(failed_because(exc))}")
                unread.append(problems[-1])
                continue
            unread.extend(f"{cli._printable(path)}: {cli._printable(t)}" for t in norows.trouble_of(told))
            counts["wal_applied"] += any(t.startswith("write-ahead log applied") for t in told)
            if kind == "webcache" and any(t.startswith("ESE database state") for t in told):
                told.append(_ese_logs_beside(session, path))
            browser = browsers.browser_of(path, kind == "chromium" and _in_a_profile(index, row) or
                                          kind == "chromium-session" and _in_a_profile(index, {"parent_path": tabs.profile_of(path)})) or {"chromium": "Chromium-based", "firefox": "Firefox", "firefox-session": "Firefox", "chromium-session": "Chromium-based",
                                                    "safari": "Safari", "webcache": "Internet Explorer",
                                                    "index.dat": "Internet Explorer"}.get(kind)
            if kind != "index.dat" and len(ie_searches):
                yield from ie_given()
            # a WebCache container's local ModifiedTime (state_local_ns) needs the zone too, though its visits carry
            # a UTC time: only local-only visits called this, so a WebCacheV01.dat never had its state's UTC said
            # (the engineering review's D-435)
            if any(e.time_ns is None and e.local_ns is not None or getattr(e, "state_local_ns", None) is not None
                   for e in events):
                localised(events)
            counts["events"] += len(events)
            if after is not None or before is not None:
                no_time[0] += sum(e.time_ns is None and not (no_ad_hosts and e.kind in ("visit", "host", "use") and
                                                             browsers.ad_domain(browsers.host_of(e.url))) for e in events)
                events = [e for e in events if e.time_ns is not None and (after is None or e.time_ns >= after) and
                          (before is None or e.time_ns < before)]
            # before searches are merged: one that was removed must not be lost in one that is still there
            copy = browsers.snapshot_of(path)
            in_newer: dict = {}             # id(event) of an older copy -> (the newer database that has it, None)
            of_profile = (copy[0] if copy else path).lower()
            program, account = browsers.copied_by(path), browsers.user_of(path)
            browser = f"{'Firefox' if kind == 'firefox' else 'Chromium-based' if kind == 'chromium' else 'unknown'} ({browser})" if program else browser
            session_file = kind in ("firefox-session", "chromium-session", "codex-pages", "safari-tabs")            # several hold the same tabs
            if session_file:
                of_profile = tabs.profile_of(path).lower()
            places = [(False, of_profile)] if (of_profile in copied or session_file) and not program else []
            places += [(True, who) for who in {account, None} if who in copied_of] if not program else [(True, account)]
            if places:
                for e in events:
                    if e.time_ns is None and not session_file:
                        continue
                    for place in places:
                        key = hash((place, e.kind, e.url, e.time_ns, e.download_path, e.search_terms, e.from_device if e.kind == "tab" else None))
                        if (program or (copy or session_file) and not place[0]) and id(e) not in in_newer and (where := in_profile.get(key, path)) != path:
                            in_newer[id(e)] = where, None
                            older[e.kind] += not program and not session_file
                            left_as_copies[0] += bool(program)
                        elif key not in in_profile and not in_profile.put(key, path):
                            past_copies[0] += 1
                if program:
                    only_copied[path] = sum(id(e) not in in_newer for e in events), program
                if copy:
                    only_there[path] = sum(id(e) not in in_newer for e in events), copy[1]
            if once:
                before_once = sum(e.kind == "search" for e in events)
                events = browsers.searches_once([e for e in events if id(e) not in in_newer]) + browsers.searches_once([e for e in events if id(e) in in_newer])
                events.sort(key=lambda e: (e.time_ns is None, e.time_ns or 0))
                merged["searches"] += before_once
                merged["kept"] += sum(e.kind == "search" for e in events)
            # One WebCache keeps a visit in its History container and in its daily and weekly MSHist ones: copies in one
            # file, which the matching below (by file) never saw (the MCP server's round r1216). Marked here, History's
            # taken as the one first listed, the others naming it
            webcache_copies: dict = {}      # id(event) -> (the file and container that has it already, that event)
            if kind == "webcache":
                held: dict = {}
                for e in sorted(events, key=lambda e: (not (e.transition or "").lower().startswith("history "),
                                                       e.time_ns or 0)):
                    # a search decoded from a visit's URL is a copy where its visit is (the MCP server's round r1217:
                    # same_as was never set on kind search rows); matched with searches, as `who` holds the kind
                    if e.time_ns is None or e.kind not in ("visit", "host", "search"):
                        continue
                    container = (e.transition or "?").split(" (", 1)[0]
                    who, second = (e.user, e.kind, e.url), e.time_ns // IE_SAME_VISIT_NS
                    first = next(((where, was) for near in (second - 1, second, second + 1)
                                  for when, where, was in held.get((*who, near), ())
                                  if abs(when - e.time_ns) <= IE_SAME_VISIT_NS and where != container), None)
                    if first is not None:
                        webcache_copies[id(e)] = f"{path} ({first[0]})", first[1]
                    else:
                        bucket = held.setdefault((*who, second), [])
                        if len(bucket) < 64:
                            bucket.append((e.time_ns, container, e))
                # Protected Mode IE keeps two History containers, partition L (Low integrity, History\Low\History.IE5)
                # and M (Medium), and copies a visit from one to the other: both named History, so not told apart
                # above, and their AccessedTime is when the copy was made, seconds apart, alike for many URLs. A weekly
                # MSHist container's AccessedTime is when the week was rolled up. One visit is one ModifiedTime (an
                # MSHist one put on UTC by the zone of record, _state_in_utc; none where no zone is known): matched on
                # it, to within a second, across two containers; History's Low one, where IE wrote the visit, kept,
                # then the Medium one (the MCP server's round r1217, on a Windows 7 PC: 42 History pairs)
                by_modified: dict = {}

                def rank(e):
                    where = (e.transition or "").lower()
                    return (0 if where.startswith("history ") and "partition l)" in where else
                            1 if where.startswith("history ") else 2, e.time_ns or 0)
                # A ModifiedTime is on-disk data a person can change: only the pairs IE itself makes are matched
                # on it (the commit security review of bb0a26cb), by each container's name and kind: History's Low
                # and Medium containers when their AccessedTimes are an hour apart at most (the copy is made in the
                # session), and History with an MSHist container whose name's dates (MSHist01YYYYMMDDYYYYMMDD) hold
                # the copy's own local ModifiedTime. Two MSHist containers are never matched on it.
                def copy_pair(kept_label, kept_time, e) -> bool:
                    kept, this = (kept_label or "").lower(), (e.transition or "").lower()
                    if not kept.startswith("history "):
                        return False
                    if this.startswith("history "):
                        return (kept.rsplit("partition ", 1)[-1] != this.rsplit("partition ", 1)[-1]
                                and e.time_ns is not None and kept_time is not None
                                and abs(e.time_ns - kept_time) <= 3600 * 10**9)
                    dates = _MSHIST_DATES.match(e.transition or "")
                    if not dates or e.state_local_ns is None:
                        return False
                    day = time.strftime("%Y%m%d", time.gmtime(e.state_local_ns // 10**9))
                    return dates[1] <= day < dates[2]

                for e in sorted(events, key=rank):
                    if e.modified_ns is None or e.kind not in ("visit", "host", "search") or id(e) in webcache_copies:
                        continue
                    who, second = (e.user, e.kind, e.url), e.modified_ns // IE_SAME_VISIT_NS
                    first = next(((label, was) for near in (second - 1, second, second + 1)
                                  for when, label, at, was in by_modified.get((*who, near), ())
                                  if abs(when - e.modified_ns) <= IE_SAME_VISIT_NS and label != e.transition
                                  and copy_pair(label, at, e)), None)
                    if first is not None:
                        webcache_copies[id(e)] = f"{path} ({first[0]})", first[1]
                    else:
                        bucket = by_modified.setdefault((*who, second), [])
                        if len(bucket) < 64:
                            bucket.append((e.modified_ns, e.transition, e.time_ns, e))
            webcache_copies.update(in_newer)
            found_searches: dict = {}       # id(event) -> the search it is the first row of
            folded: set = set()             # id(event) of the other rows of a search
            if by_search and kind != "index.dat":
                rows_held = Capped(websearch.MAX_SEARCHES_HELD)
                for e in events:
                    if e.kind == "search" and not (visits_once and id(e) in webcache_copies):
                        where, original = webcache_copies.get(id(e), (None, None))
                        # a search that is in the profile too is not put together with one that is only in this older copy
                        rows_held.add(websearch.Row(e, (browser, path), f"{path}\0{where}" if (copy or program) and where else path, where, original))
                groups, folded = websearch.searches(rows_held.items)
                found_searches = {id(s.first.event): s for s in groups}
                search_rows["read"] += len(rows_held) + rows_held.dropped
                search_rows["past"] += rows_held.dropped
            for e in events:
                same_as, original = webcache_copies.get(id(e), (None, None))
                if same_as is not None and not copy and not program and not session_file:
                    duplicates[e.kind] += 1
                if kind == "index.dat" and e.time_ns is not None:
                    # within a second: XP writes each copy's time apart (10 to 151 ms later in the weekly MSHist files
                    # on the Hacking Case, where 19 copies had been missed by an exact match)
                    # bucketed by second, so a check looks at three short lists only, whatever a crafted file repeats
                    # (the commit security review: one list per URL made it quadratic)
                    who, second = (e.user or browsers.user_of(path), e.kind, e.url), e.time_ns // IE_SAME_VISIT_NS
                    first = next(((where, was) for near in (second - 1, second, second + 1)
                                  for when, where, was in ie_seen.get((*who, near), ())
                                  if abs(when - e.time_ns) <= IE_SAME_VISIT_NS and where != path), None)
                    if first is not None:
                        (same_as, original), duplicates[e.kind] = first, duplicates[e.kind] + 1
                    else:
                        bucket = ie_seen.setdefault((*who, second), [])
                        if len(bucket) < 64:
                            bucket.append((e.time_ns, path, e if e.kind == "search" and by_search else None))
                if once and same_as and e.kind == "search":
                    # the same visit as a row given already, from another index.dat
                    merged["copies"] += 1
                    continue
                if visits_once and same_as:
                    merged["copies_out"] += 1
                    continue
                if no_ad_hosts and e.kind in ("visit", "host", "use"):
                    ad = browsers.ad_domain(browsers.host_of(e.url))
                    if ad:
                        ad_hosts[ad] += 1
                        continue
                if id(e) in folded:
                    continue
                if by_search and e.kind == "search" and kind == "index.dat":
                    search_rows["read"] += 1
                    if ie_searches.add(websearch.Row(e, (browser, path), websearch.profile_of(path, kind), same_as,
                                                     original)):
                        continue
                    search_rows["past"] += 1
                yield given(e, browser, path, same_as, found_searches.get(id(e)))
            problems.extend(f"{cli._printable(path)}: {cli._printable(t)}" for t in told)
        yield from ie_given()
        result.summary.update(counts, problems=len(problems))
        norows.no_time(result, no_time[0], "event(s)")
        result.notes.append(f"{counts['databases']} history database(s), {counts['events']} event(s) read, "
                            f"{counts['shown']} shown; times are UTC, to the microsecond; records SQLite and ESE "
                            f"have freed are not recovered (index.dat's freed records are listed, marked freed)")
        if url_kinds:
            result.summary["url_kinds"] = dict(url_kinds.most_common())
            aside = {k: n for k, n in url_kinds.items() if k not in ("web", "ftp")}
            if aside:
                result.notes.append("not web sites, by url_kind: "
                                    + ", ".join(f"{n} {k}" for k, n in sorted(aside.items(), key=lambda x: (-x[1], x[0])))
                                    + ". file is a file on this computer, file share one opened from the computer "
                                      "`host` names, mail an Outlook item, program a browser's own page or help file, "
                                      "host record a name alone (Internet Explorer's: a site, or a computer whose files "
                                      "were opened)")
        if sources:
            result.summary["visit_sources"] = dict(sources.most_common())
            result.notes.append("how visits came into the history, where the browser says so, by visit_source: " + ", ".join(f"{n} {what}" for what, n in sources.most_common())
                                + (f"; {len(devices)}{' or more' if devices.full else ''} other device(s), by from_device" if len(devices) else "")
                                + ". A visit synced from another device was not made on this computer, and its time is of that device's clock. A visit without such a mark can still be of a program")
        if open_pages[0]:
            result.summary["tab_pages"], result.summary["tab_pages_not_in_history"] = open_pages
            result.notes.append(f"{open_pages[0]} page(s) of tabs that were open, or closed a short time before (kind tab; state says which). In a Chromium browser the time is that of the page, "
                                "and last_time when the tab was closed or last in front. In Firefox a tab has a time for the page that it showed only: when it was last in front, or closed. "
                                "Safari gives one page for each tab, and can name a private window or a device of the same iCloud account in state; its tabs are not compared with its history. "
                                "The files of Firefox and Chromium have no private windows. More than one of its files can have the same tab: the others have same_as"
                                + (f". {open_pages[1]} of these pages have no visit in the history of their profile (in_history false): those visits were removed, became old, or were not recorded" if open_pages[1] else ""))
        if used[0]:
            result.summary["uses"], result.summary["uses_without_visit"] = used
            result.notes.append(f"{used[0]} row(s) of kind use: a page of Firefox that was in front, with the seconds that it was looked at and the keys pressed on it. "
                                "A program that drives the browser can send keys too"
                                + (f". {used[1]} of them are of a page with no visit in the history: those visits were removed since, or became old" if used[1] else ""))
        if ai_services:
            result.summary["ai_services"] = dict(ai_services.most_common())
            result.notes.append("rows with an address of an AI service, by ai_service: " + ", ".join(f"{n} {name}" for name, n in ai_services.most_common())
                                + f". It goes by {len(browsers.AI_SITES)} addresses that cdexp lists, so others are possible. A visit does not show what was written there")
        if accounts:
            def when(ns):
                return _microseconds(ns)
            result.summary["url_accounts"] = [
                {"account": got[0], "parameter": name, "host": host, "rows": got[1], "first": when(got[2]),
                 "last": when(got[3])}
                for (host, name, _), got in sorted(accounts.items(), key=lambda item: (-item[1][1], str(item[0])))]
            result.notes.append(
                f"{len(accounts)} account name(s) in the visits' and downloads' URLs (url_accounts, and in the summary "
                f"with each one's host, rows and times): a parameter called for one (login, user, email, Yahoo's .id "
                f"and the like), any parameter's value that is an email address, or the URL's own user name. It is "
                f"what the page's address says, not proof that anyone signed in or that the account was made: an "
                f"address in a link or a search may be another person's"
                + (f"; {past_accounts[0]} more row(s) name others past the first {_ops.MAX_ACCOUNTS_COUNTED}, not in the "
                   f"summary" if past_accounts[0] else ""))
        if search_rows["read"]:
            result.summary["search_rows"], result.summary["searches"] = search_rows["read"], search_rows["given"]
            result.notes.append(
                f"{search_rows['read']} search row(s), one per visit of a search's URL, given as {search_rows['given']} "
                f"search(es): the same terms (upper and lower case alike), engine and browser profile, each visit within "
                f"{websearch.SEARCH_GAP_NS // 60_000_000_000} minutes of the one before, are one search, at its first time. "
                f"times_seen counts its visits, search_url_count its URLs, search_copies Internet Explorer's copies of "
                f"those visits, and last_time is its last visit. --search-urls (search_urls) lists every URL's row"
                + (f"; {search_rows['past']} row(s) past the first {websearch.MAX_SEARCHES_HELD} held at once are listed "
                   f"one by one" if search_rows["past"] else ""))
        if no_ad_hosts:
            result.summary["ad_hosts_left_out"] = dict(ad_hosts.most_common())
            result.notes.append(
                f"no_ad_hosts: {sum(ad_hosts.values())} visit(s) to advertising and measuring hosts left out"
                + (" (" + ", ".join(f"{n} {d}" for d, n in ad_hosts.most_common()) + ")" if ad_hosts else "")
                + f": hosts under {len(browsers.AD_DOMAINS)} domains cdexp lists, so others are still here; searches "
                  f"and downloads are always given. A visit to one can still matter: a click on an advertisement goes "
                  f"through one, and says when a page was open")
        if once:
            result.summary["searches_merged"] = merged["searches"] - merged["kept"] + merged["copies"]
            result.notes.append(f"search_once: {merged['searches']} search row(s) read as {merged['kept']}, one per "
                                f"terms in each history database (compared casefolded), at the first time, with "
                                f"times_seen and last_time; a search made again later is merged too, so last_time "
                                f"and times_seen are where to look for it"
                                + (f"; {merged['copies']} more left out as copies of a search another database "
                                   f"gave (same_as)" if merged["copies"] else ""))
        if local_only["converted"]:
            result.summary["local_offsets"] = dict(offsets)
            result.notes.append(f"{local_only['converted']} event(s) from weekly MSHist files, which record only the "
                                f"machine's local time, put on UTC with the zone of record, {zone.label} ({zone.source}): "
                                + ", ".join(f"UTC{o} for {n}" for o, n in sorted(offsets.items()))
                                + "; each one's state says which")
        if local_only["left"]:
            result.notes.append(f"{local_only['left']} event(s) from weekly MSHist files have no time: they record "
                                f"only the machine's local time (in state), and no zone of record is known to put it on "
                                f"UTC (set one with `cdexp zone`)")
        if duplicates:
            result.summary["same_as"] = dict(duplicates)
            result.notes.append(f"{sum(duplicates.values())} Internet Explorer event(s) are taken as copies of the same visit (the same "
                                f"user, URL and time, to within a second: XP writes each copy's time apart) another "
                                f"index.dat or WebCache container listed first (Internet Explorer keeps a visit in its "
                                f"History index.dat or container and in its daily and weekly MSHist ones, and in "
                                f"Protected Mode copies one from its Low History container to its Medium one, the same "
                                f"ModifiedTime in both): same_as "
                                f"names that file or container. Keep the rows with no same_as to count each visit once"
                                + (f"; visits_once: {merged['copies_out']} of them left out" if visits_once else
                                   " (visits_once leaves them out)"))
        if only_there:
            result.summary["older_copies"], result.summary["only_in_older_copies"] = len(only_there), sum(n for n, _ in only_there.values())
            result.notes.append(f"{len(only_there)} database(s) are older copies that the browser made of a profile's history at a new version (older_copy names it): "
                                + "; ".join(f"{cli._printable(path)}: {n} event(s) that are in no newer one" for path, (n, _) in list(only_there.items())[:20])
                                + (f"; and {len(only_there) - 20} more" if len(only_there) > 20 else "")
                                + ". Those were removed from the history since: by a person, by the browser as they became old, or by a program. "
                                  "The others have same_as" + (f"; visits_once: {sum(older.values())} of them left out" if visits_once else " (visits_once leaves them out)"))
        if only_copied:
            result.summary["program_copies"], result.summary["only_in_program_copies"] = len(only_copied), sum(n for n, _ in only_copied.values())
            result.notes.append(f"{len(only_copied)} database(s) are copies of a person's history that a program made (copied_by names it): "
                                + "; ".join(f"{cli._printable(path)}, by {program}: {n} event(s) that are in no history read here" for path, (n, program) in list(only_copied.items())[:20])
                                + (f"; and {len(only_copied) - 20} more" if len(only_copied) > 20 else "")
                                + ". Those can have been removed from the history since, or are of a browser whose history is not here. The others have same_as"
                                + (f"; visits_once: {left_as_copies[0]} of them left out" if visits_once else " (visits_once leaves them out)"))
        if past_copies[0]:
            programs = " or a program's copy" if only_copied else ""
            result.notes.append(f"{past_copies[0]} event(s) past the first {MAX_COPY_KEYS} of profiles with older copies{programs} were not compared: they can have copies without same_as")
        driven = collections.Counter(program for path in found if (program := browsers.driven_by(path)))
        if driven:
            result.summary["driven_by"] = dict(driven.most_common())
            result.notes.append("profiles that a program keeps for an AI agent or a script, by the names of their folders (driven_by): "
                                + ", ".join(f"{n} of {program}" for program, n in driven.most_common())
                                + ". A person can use such a profile too. An agent that uses a person's own profile leaves no mark that cdexp knows of, except Chrome's own (visit_source)"
                                + ("; browser-use can begin with a copy of a person's profile, so the same visits can be there" if any(p in driven for p in browsers.COPIES_A_PERSON) else ""))
        if tor_error:
            result.notes.append(tor_error)
        if tors:
            result.summary["tor_browsers"] = tors
            result.notes.extend(cli._printable(browsers.tor_said(t)) for t in tors)
            if more_tors:
                result.notes.append(f"more than {browsers.MAX_TOR} Tor Browser folders: the rest not looked at")
        if deleted:
            result.notes.append(f"{deleted} deleted history database(s) in the index not read")
        unknown, unasked = _databases(session, elsewhere)
        if unknown:
            result.summary["other_places"] = len(unknown)
            result.notes.append(f"{len(unknown)} SQLite database(s) named History or History.db are at places that are no browser's known here, so "
                                f"they are not read (e.g. {cli._printable(unknown[0])}): with the path given, they are")
        if unasked:
            result.notes.append(f"{unasked} more file(s) named History or History.db at such places were not looked at")
        if other_index:
            result.notes.append(f"{other_index} other index.dat file(s) not read: Internet Explorer's cache "
                                f"(Content.IE5), cookies and the like, which are not history")
        result.notes.extend(_ops.not_read_paths(session, missing))
        result.notes.extend(problems)

    columns = BROWSER_COLUMNS
    source = rows
    if getattr(opts, "clock_corrected", False):
        # the times a browser wrote while Windows' clock was wrong, as timeline --clock-corrected does them; the
        # recorded time stays in its column, the corrected one beside it (the MCP server's eval round r1204)
        clock_notes: list = []
        clock = _ops.clock_known(session, log, notes=clock_notes)
        columns = BROWSER_COLUMNS + _ops.CORRECTED_COLUMNS
        tally = collections.Counter()

        def source():
            for r in rows():
                if (r["visit_source"] or "").startswith(browsers.SYNCED):           # another device's clock wrote it
                    r["time_corrected"], r["clock_note"], r["time_estimated"] = None, "not corrected: the visit was made on another device, by that one's clock", None
                    yield r
                    continue
                fixed, note, offered = _ops.clock_checked(r, ("time", "end_time", "last_time"), clock, tally)
                r["time_corrected"], r["clock_note"], r["time_estimated"] = _microseconds(fixed), note, offered
                yield r
            result.summary["clock_corrected"] = dict(tally)
            result.notes.extend(clock_notes)
            result.notes.append(
                f"--clock-corrected: {len(clock.windows)} stretch(es) Windows wrote on a wrong clock (clock-changes); "
                f"{tally['corrected']} time(s) corrected, {tally['ambiguous']} left as written where the clock ran "
                f"the same stretch twice, {tally['not known']} outside every such stretch said to be on a clock not "
                f"known{_ops.outside_said(tally)}; time keeps what the browser recorded, time_corrected the corrected time "
                f"and clock_note each correction. A visit that the browser marks as synced from another device "
                f"is not corrected: that one's clock wrote it")

    def as_csv(rows, _summary):
        yield _csv_line(columns)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in columns])

    result = Result("browser-history", [(c, c.replace("_", " ")) for c in columns], [], {})
    result.rows = source()
    result.renderers = {"csv": as_csv, "json": _jsonl}
    return norows.explained(session, result, lambda: [
        Looked("history databases", len(found), unread, counts["events"], missing=missing, places=opts.path or None,
               asked=f"only {', '.join(sorted(kinds))}" if opts.kinds else "the filters given",
               uncounted=bool(opts.kinds)),
        *([Looked("deleted history databases", deleted, ["only live ones are read"])] if deleted else [])])
