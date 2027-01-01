"""Windows program-execution analyses, moved from ops.py with no change of behaviour (the owner's lifecycle choice of 2026-12-19: ops.py split into a module per analysis, a group at a time): prefetch and execution. launched and ps-history, which call these by ops' names (tests replace them there), stay in ops. ops re-exports their names."""

from __future__ import annotations

from .. import ops as _ops
from ..unread import failed_because

from .. import cli
from .. import norows
from ..norows import Looked
from .. import registry
import collections
import fnmatch
import json
import re
from ..ops import (EXECUTION_COLUMNS, EXECUTION_SOURCES, PREFETCH_CANDIDATES, PREFETCH_COLUMNS, PREFETCH_DEFAULT, PREFETCH_LIST_COLUMNS, PREFETCH_NO_CREATED, PREFETCH_ONLY_HERE, Result, _csv_line, _jsonl, _simple_result, clock_corrected)

PREFETCH_FILES = re.compile(r"(?i)^/windows/prefetch/.")


def _json_cells(row: dict, columns: list[str]) -> list:
    """CSV cells of a row whose lists are written as compact JSON."""
    return ["" if row[c] is None else json.dumps(row[c], separators=(",", ":"), ensure_ascii=False)
            if isinstance(row[c], (list, dict)) else row[c] for c in columns]


def run_prefetch(session, opts, log) -> Result:
    """Windows Prefetch files (prefetch.py): each .pf file named, or under each folder named, with the executable,
    its run count, up to eight last run times, the volumes and the files it loaded."""
    from .. import files, prefetch

    index = session.index
    try:
        from .. import volmeta

        this_serial = volmeta.read(session.volume).get("serial")       # "XXXX-XXXX", as a prefetch file gives it
    except Exception:
        this_serial = None
    found, missing = {}, []
    for path in opts.path or [PREFETCH_DEFAULT]:
        entries = index.lookup_all(path, case_insensitive=session.case_insensitive)
        if not entries:
            missing.append(path)
            continue
        entry = entries[0]          # a live entry before a deleted one at the same path
        if entry["kind"] == "dir":
            for row in index.walk(entry["path"]):
                if row["kind"] == "file" and not row["deleted"] and row["name"].lower().endswith(".pf"):
                    found.setdefault(row["path"], row)
        elif entry["kind"] == "file":
            found.setdefault(entry["path"], entry)
        else:
            missing.append(path)
    looked_at = set(found)          # those that --name leaves out included
    wanted = [n.lower() for n in getattr(opts, "names", None) or []]
    skipped = 0
    if wanted:          # by the executable's name in the file's (NAME.EXE-HASH.pf): nothing else is read
        import fnmatch

        def executable_of(path):
            stem = path.rsplit("/", 1)[-1]
            stem = stem[:-3] if stem.lower().endswith(".pf") else stem
            return stem.rsplit("-", 1)[0] if "-" in stem else stem
        kept = {p: r for p, r in found.items() if any(fnmatch.fnmatchcase(executable_of(p).lower(), w) for w in wanted)}
        skipped, found = len(found) - len(kept), kept
    corrected = getattr(opts, "clock_corrected", False)
    if corrected and getattr(opts, "list_only", False):
        raise SystemExit("--list reads no prefetch file: it takes no --clock-corrected")
    if corrected and session.volume.fs_type != "ntfs":
        raise SystemExit("--clock-corrected reads the clock changes this Windows volume logged: an NTFS volume's")
    columns = PREFETCH_COLUMNS + (_ops.CORRECTED_COLUMNS if corrected else [])
    problems, unmatched = [], [0]

    def looked():
        return [Looked("prefetch files", len(found), problems, unmatched[0], aside=skipped, missing=missing,
                       places=opts.path or [PREFETCH_DEFAULT], asked="the names or the loaded files given")]

    if getattr(opts, "list_only", False):
        # --list: which programs have a prefetch file, from the files' own names and times in the index, with no
        # file read (the cdexp MCP server's rounds to r1113: a whole read of Windows 10's Prefetch was refused for
        # its cost, and the runs guessed --name patterns, missing ARP, NETSH and others on the first try)
        counted = bool(getattr(opts, "run_counts", False))

        def run_count_of(path, row):
            """--run-counts: (run count, last run, note) read from the file itself; the row stays a list's row (the
            MCP server's round r1203: a prefetch list with run counts, without every file's volumes and loaded
            files)."""
            if (row["size"] or 0) > prefetch.MAX_PF:
                return None, None, f"{row['size']} bytes, larger than {prefetch.MAX_PF}: not read"
            try:
                pf = prefetch.parse(b"".join(files.stream(session.volume, session.disk, row)))
            except Exception as exc:     # PrefetchError, or the file's contents unavailable
                return None, None, f"not read: {cli._printable(failed_because(exc))}"
            last = cli._time_full(pf.run_times_ns[0]) if pf.run_times_ns else None
            return pf.run_count, last, "; ".join(pf.notes) or None

        def listed(result):
            unread = 0
            for done, (path, row) in enumerate(sorted(found.items())):
                stem = row["name"][:-3] if row["name"].lower().endswith(".pf") else row["name"]
                name, _, digest = stem.rpartition("-")
                known = bool(name) and re.fullmatch(r"[0-9A-Fa-f]{8}", digest) is not None
                runs, last, note = None, None, None
                if counted:
                    if done:
                        log(f"read {done} of {len(found)} prefetch files")
                    runs, last, note = run_count_of(path, row)
                    unread += runs is None
                yield {"executable": name if known else stem, "prefetch_hash": digest.upper() if known else None,
                       "file": path, "size": row["size"], "file_created": cli._time_full(row["btime"]),
                       "file_modified": cli._time_full(row["mtime"]), "run_count": runs, "last_run": last,
                       "note": note}
            result.summary.update(files=len(found), listed_only=not counted,
                                  **({"unreadable": unread} if counted else {}),
                                  **({"skipped_by_name": skipped} if wanted else {}))
            if counted:
                result.notes.append(f"--run-counts: each file read for its run count and last run (UTC); "
                                    f"{unread} not read, each with its reason in note")
            result.notes.append(
                f"{len(found)} prefetch file(s) listed by their names" + ("" if counted else ", none read") +
                f": executable and prefetch_hash are "
                f"the file name's two parts (NAME-HASH.pf; the name is cut at 29 characters), and file_created and "
                f"file_modified are the .pf file's own times, which Windows sets when the program is first run and "
                f"when it is last run (as a rule: copying or restoring the file changes them). Run counts and "
                f"the last run are read with --run-counts (API run_counts); all run times and loaded files with "
                f"--name (API name), without --list")
            result.notes.extend(_ops.not_read_paths(session, missing))
        return norows.explained(session, _simple_result("prefetch", PREFETCH_LIST_COLUMNS, listed), looked,
                            beside=lambda: norows.elsewhere(session, opts, "prefetch files", PREFETCH_FILES, looked_at, ends=(".pf",)))
    log(f"reading {len(found)} prefetch file(s)")

    with_files = bool(getattr(opts, "files", False))
    # files_matching: a filter on each element of a run's loaded files (the MCP server's round r1218: files could only
    # be taken whole, so "which programs loaded a file from E:" meant reading every list)
    loaded_globs = [g.lower() for g in getattr(opts, "files_matching", None) or []]

    def matching(pf) -> list | None:
        if not loaded_globs:
            return None
        import fnmatch

        return [f for f in pf.files if any(fnmatch.fnmatchcase(f.lower(), g) for g in loaded_globs)]

    def candidates(name: str | None) -> list | None:
        """Files on this volume with the executable's name, any case, live or deleted (a name cut at the format's 29
        characters matched as a start), when the prefetch file holds no path for it: candidates, not its path (the
        MCP server's round r1218: WHOIS.EXE's own path was not in its list, while /Program Files/Whois/whois.exe
        was on the volume)."""
        if not name:
            return None
        pattern = name.replace("*", "?") + ("*" if len(name) >= prefetch.NAME_CHARS else "")
        found = []
        for row in index.find(pattern):
            if row["kind"] == "file":
                found.append(row["path"] + (" (deleted)" if row["deleted"] else ""))
                if len(found) >= PREFETCH_CANDIDATES:
                    break
        return found

    def rows():
        # Every file is parsed before the first row is given: loaded_only_here compares each with the others of its
        # executable. A cancel still gives the rows parsed so far (feature analysis-partial).
        parsed = []
        try:
            for item in parsed_files():
                parsed.append(item)
        except BaseException as exc:
            if isinstance(exc, GeneratorExit):
                raise
            yield from made(parsed)
            raise
        yield from made(parsed)
        summary_and_notes()

    def made(parsed):
        # What a run loaded that no other prefetch file of the same executable loaded: one program that hosts others
        # (rundll32.exe, one prefetch file per command line) is told apart by the DLL or applet it ran (the MCP
        # server's round r1110, item 6: 15 RUNDLL32.EXE rows on the Hacking Case, one path among them)
        groups = {}
        for _, pf, _, _ in parsed:
            groups.setdefault((pf.executable or "").upper(), []).append(pf)     # by name: a path can be missing
        seen = {key: collections.Counter(f.upper() for pf in members for f in set(pf.files))
                for key, members in groups.items() if len(members) > 1}
        for path, pf, exe_path, exe_note in parsed:
            hits = matching(pf)
            if hits is not None and not hits:
                unmatched[0] += 1
                continue
            counts = seen.get((pf.executable or "").upper())
            only = None
            if counts is not None:
                only = list(dict.fromkeys(f for f in pf.files if counts[f.upper()] == 1))[:PREFETCH_ONLY_HERE]
            times = [cli._time_full(ns) for ns in pf.run_times_ns]
            # the path split from its device, and the device's serial from the file's own volume list, so it can be
            # matched to a volume (the MCP server's round r1203: \VOLUME{...} prefixes read as paths)
            device, relative = prefetch.split_device(exe_path)
            serial = next((v.serial for v in pf.volumes if device and v.device_path
                           and v.device_path.upper() == device.upper()), None)
            # Whether that is this volume (the same serial), and the path on it as the index has it: a filter on the
            # \VOLUME{...} text matches nothing across files, its first half (the volume's creation time) differing
            # (the MCP server's round r1212: FILEZILLA.EXE's \VOLUME{01d73a10b8b64f80-92b8d553} against 01d74ccc...)
            here = None if serial is None or this_serial is None else serial.upper() == this_serial.upper()
            path_here = None
            if here and relative:
                hit = index.lookup_all("/" + relative.replace("\\", "/").lstrip("/"), case_insensitive=True)
                path_here = hit[0]["path"] if hit else None
            yield {"executable": pf.executable, "executable_path": exe_path,
                   "executable_candidates_here": candidates(pf.executable) if exe_path is None else None,
                   "executable_volume": device,
                   "executable_volume_serial": serial, "executable_relative": relative if exe_path else None,
                   "executable_on_this_volume": here, "executable_path_here": path_here,
                   "prefetch_hash": pf.prefetch_hash,
                   "version": pf.version,
                   "run_count": pf.run_count, "last_run": times[0] if times else None, "run_times": times,
                   "volumes": [{"serial": v.serial, "created": cli._time_full(v.created_ns)
                                if v.created_ns is not None else None, "device_path": v.device_path,
                                # what a volume with no creation time is, said rather than left bare (the MCP
                                # server's round r1212: FILEZILLA.EXE's 712D-AD43 had none, and no explanation)
                                **({"note": PREFETCH_NO_CREATED} if v.created_ns is None else {})}
                               for v in pf.volumes],
                   "loaded_only_here": only,
                   "files": pf.files if with_files else None, "files_total": pf.files_total,
                   "files_matching": hits, "file": path,
                   "compressed": pf.compressed,
                   "note": "; ".join(pf.notes + ([exe_note] if exe_note else [])) or None}

    def parsed_files():
        for done, (path, row) in enumerate(sorted(found.items())):
            if done:            # every file: over HTTPS each is slow, and a GUI job's cancel takes effect here
                log(f"read {done} of {len(found)} prefetch files")
            if (row["size"] or 0) > prefetch.MAX_PF:
                problems.append(f"{cli._printable(path)}: {row['size']} bytes, larger than {prefetch.MAX_PF}; not read")
                continue
            try:
                pf = prefetch.parse(b"".join(files.stream(session.volume, session.disk, row)))
            except Exception as exc:     # PrefetchError, or the file's contents unavailable
                problems.append(f"{cli._printable(path)}: not read: {cli._printable(failed_because(exc))}")
                continue
            # The full path, from the files it loaded: the header has only the name
            yield (path, pf, *prefetch.executable_path(pf))

    def summary_and_notes():
        result.summary.update(files=len(found), unreadable=len(problems))
        if loaded_globs:
            result.summary.update(without_a_match=unmatched[0])
            result.notes.append(f"files_matching: only prefetch files that loaded a file matching "
                                f"{', '.join(loaded_globs)} (any case, on the whole path as the file holds it, "
                                f"device prefix included (\\VOLUME{{...}}, or \\DEVICE\\HARDDISKVOLUMEn on XP), so "
                                f"begin a pattern with *); {unmatched[0]} "
                                f"read had none and are not listed. A prefetch file holds at most "
                                f"{prefetch.MAX_FILES} loaded files")
        result.notes.append(f"{len(found)} prefetch file(s); times are UTC; run_times holds up to 8 (Windows 8 on), "
                            f"most recent first; executable is as the file holds it, at most 29 characters (the "
                            f"format's limit, so a longer name is cut short there too), executable_path its full "
                            f"path as recorded among the files it loaded; rows of one executable differ by "
                            f"prefetch_hash and file (Windows keeps one prefetch file per path, and for programs that "
                            f"host others, such as rundll32.exe, per command line), and loaded_only_here gives up to "
                            f"{PREFETCH_ONLY_HERE} files a run loaded that no other prefetch file of the same executable name "
                            f"read here did (null when it has no other): for rundll32.exe, the DLL or applet it ran; "
                            + (f"files lists at most {prefetch.MAX_FILES} per prefetch file" if with_files else
                               "files_total counts the files each run loaded (--files lists them)"))
        if wanted:
            result.notes.append(f"only executables named {', '.join(cli._printable(n) for n in wanted)} (by the "
                                f"prefetch file's name, before reading it): {skipped} other file(s) not read")
        result.notes.extend(_ops.not_read_paths(session, missing))
        result.notes.extend(problems)

    def as_csv(rows, _summary):
        yield _csv_line(columns)
        for r in rows:
            yield _csv_line(_json_cells(r, columns))

    result = Result("prefetch", [(c, c.replace("_", " ")) for c in columns], [], {})
    result.rows = (clock_corrected(session, rows(), ("last_run", "run_times"), result, log, "the prefetch file")
                   if corrected else rows())
    result.renderers = {"csv": as_csv, "json": _jsonl}
    return norows.explained(session, result, looked,
                            beside=lambda: norows.elsewhere(session, opts, "prefetch files", PREFETCH_FILES, looked_at, ends=(".pf",)))


def _userassist_count_note(entry: dict) -> str | None:
    """How a version 3 (XP, 2003) run count was read, with the stored value (the MCP server's round r1218: whether the
    5 had been taken off could not be told from the row). Windows starts that count at 5."""
    if entry["format"] != "version 3":
        return None
    stored = entry.get("stored_count")
    if stored is not None and stored < 5:
        return (f"version 3: the stored count is {stored}, under the 5 Windows starts a program's count at, so no "
                f"run count is given (such values are common on XP, often 2, many of them Start menu shortcuts and "
                f"UEME_CTL entries: what they count is not established)")
    return f"version 3: run_count is the stored count, {stored}, less the 5 Windows starts it at"


def run_execution(session, opts, log) -> Result:
    """Program execution evidence in the registry (execution.py): UserAssist from every NTUSER.DAT, the Shimcache
    from every SYSTEM hive (in its order), Amcache.hve's files, and the BAM and DAM of every SYSTEM hive; hives are read
    with their logs replayed."""
    from .. import execution, timezone

    index, volume, disk = session.index, session.volume, session.disk
    sources = [s for s in EXECUTION_SOURCES if s in (opts.sources or EXECUTION_SOURCES)]
    problems, counts = [], {s: 0 for s in sources}
    looked: list[Looked] = []       # what each source was looked for in, as it is read
    artifacts: dict = {}            # the files that gave a row: in order, as a set

    def looking(source, what, found, more=False, places=None):
        looked.append(Looked(f"{what} ({source})", len(found), ["more of them are here, not read"] if more else [],
                             places=places))
        if not found and what != "RecentFileCache.bcf" and what != "Amcache.hve":     # Amcache.hve has a note of its own
            informed.append(f"no {what} found on this volume: no {source} read")

    def trouble(said, unread=True):
        problems.append(said)
        if unread:
            looked[-1].trouble.append(said)

    def row(source, path, **fields):
        counts[source] += 1
        out = dict.fromkeys(EXECUTION_COLUMNS)
        out.update(source=source, path=path, **fields)
        artifacts[fields["artifact"]] = True
        return out

    def when(ns):
        return cli._time_full(ns) if ns is not None else None

    def hive_of(hive_row, read):
        """read(hive) for one hive file, or None with the reason in the notes."""
        try:
            hive, _ = execution.load(volume, disk, index, hive_row)
            found, notes = read(hive)
            notes = registry.add_lookup_notes(list(notes), hive)
        except Exception as exc:     # a crafted hive can fail anywhere in the parser
            trouble(f"{cli._printable(hive_row['path'])}: {cli._printable(failed_because(exc))}")
            return None
        kept = norows.trouble_of(notes)
        for n in notes:
            trouble(f"{cli._printable(hive_row['path'])}: {cli._printable(n)}", n in kept)
        return found

    informed: list = []

    def rows():
        if "userassist" in sources:
            hives, more = execution.user_hives(index)
            log(f"reading UserAssist from {len(hives)} NTUSER.DAT hive(s)")
            looking("userassist", "NTUSER.DAT hives", hives, more)
            if more:
                problems.append(f"more than {execution.MAX_USER_HIVES} NTUSER.DAT files: only the first ones read")
            for hive_row in hives:
                parts = hive_row["path"].rsplit("/", 2)
                user = parts[-2] if len(parts) == 3 and parts[-2] else None
                for e in hive_of(hive_row, execution.userassist) or ():
                    yield row("userassist", e["path"], time=when(e["last_run"]), time_is="last run",
                              run_count=e["run_count"], focus_count=e["focus_count"], focus_time_ms=e["focus_time_ms"],
                              user=user, artifact=hive_row["path"], key=e["key"],
                              note=_userassist_count_note(e))
        if "shimcache" in sources:
            hives, more = timezone.config_hives(index, "system")
            log(f"reading the Shimcache from {len(hives)} SYSTEM hive(s)")
            looking("shimcache", "SYSTEM hives", hives, more)
            for hive_row in hives:
                for key, data in hive_of(hive_row, execution.shimcache_values) or ():
                    try:
                        what, entries = execution.shimcache(data)
                    except Exception as exc:
                        trouble(f"{cli._printable(hive_row['path'])} {key}: {cli._printable(failed_because(exc))}")
                        continue
                    for e in entries:
                        yield row("shimcache", e["path"], time=when(e["last_modified"]), time_is="file last modified",
                                  position=e["position"], size=e["size"], artifact=hive_row["path"],
                                  key=f"{key}\\AppCompatCache", note="; ".join(p for p in (what, e["note"]) if p))
        if "amcache" in sources:
            hives, more = execution.amcache_hives(index)
            log(f"reading {len(hives)} Amcache.hve hive(s)")
            looking("amcache", "Amcache.hve", hives, more)
            if not hives:
                recent = index.db.execute("SELECT path FROM entries WHERE deleted = 0 AND kind = 'file' AND "
                                          "lower(name) = 'recentfilecache.bcf' LIMIT 1").fetchone()
                informed.append("no Amcache.hve on this volume: Windows 8 and later keep one (Windows 7 only with "
                                "later compatibility updates), so none is usual on Windows 7 and earlier"
                                + (f"; Windows 7's RecentFileCache.bcf is here ({cli._printable(recent['path'])}), "
                                   f"read as source recentfilecache" if recent else ""))
            for hive_row in hives:
                for e in hive_of(hive_row, execution.amcache) or ():
                    yield row("amcache", e["path"], time=when(e["written"]), time_is="key written", sha1=e["sha1"],
                              size=e["size"], link_date=e["link_date"], artifact=hive_row["path"], key=e["key"],
                              note=f"product {e['product']}" if e["product"] else None)
        if "recentfilecache" in sources:
            # Windows 7's list of programs the Application Experience service saw start since its last inventory
            # run (the MCP server's round r1221: named and left unread). Its entries carry no time: the file's own
            # last write is given, and said to be the file's
            caches = execution.recentfilecache_files(index)
            looking("recentfilecache", "RecentFileCache.bcf", caches)
            for cache in caches:
                try:
                    paths, notes = execution.recentfilecache(_ops._read_capped(session, cache, execution.MAX_RFC_FILE))
                except Exception as exc:
                    trouble(f"{cli._printable(cache['path'])}: not read: {cli._printable(failed_because(exc))}")
                    continue
                for n in notes:
                    trouble(f"{cli._printable(cache['path'])}: {n}")
                for position, path in enumerate(paths):
                    yield row("recentfilecache", path, time=when(cache["mtime"]),
                              time_is="the cache file's last write (its entries carry no time)", position=position,
                              artifact=cache["path"],
                              note="started since the Application Experience service's last inventory run, which "
                                   "empties the list (Windows 7): a program started, not when")
        if "bam" in sources:
            hives, more = timezone.config_hives(index, "system")
            log(f"reading BAM and DAM from {len(hives)} SYSTEM hive(s)")
            looking("bam", "SYSTEM hives", hives, more)
            for hive_row in hives:
                for e in hive_of(hive_row, execution.bam) or ():
                    note = "DAM (Desktop Activity Moderator)" if e["service"] == "DAM" else None
                    note = "; ".join(filter(None, [note, "a packaged app" if e["packaged"] else None])) or None
                    yield row("bam", e["path"], time=when(e["last_run"]), time_is="last run", user=e["sid"],
                              artifact=hive_row["path"], key=e["key"], note=note)
        result.summary.update(counts, problems=len(problems))
        result.notes.append("times are UTC; a Shimcache time is the file's last-modified time, not a run time, and "
                            "position 0 is the most recent entry; UserAssist counts what Explorer started; a BAM "
                            "path names a volume as Windows numbered it (\\Device\\HarddiskVolumeN), and its user is "
                            "a SID (cdexp accounts names them)")
        if len(places := norows.installations(artifacts)) > 1:
            result.summary["installations"] = places
            result.notes.append(f"the rows are of {len(places)} Windows installations or copies of one: "
                                + ", ".join(cli._printable(place) for place in places[:5])
                                + (f" and {len(places) - 5} more" if len(places) > 5 else "") + "; a row's artifact says which")
        result.notes.extend(informed)
        result.notes.extend(problems)

    def as_csv(rows, _summary):
        yield _csv_line(EXECUTION_COLUMNS)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in EXECUTION_COLUMNS])

    result = Result("execution", [(c, c.replace("_", " ")) for c in EXECUTION_COLUMNS], [], {})
    result.rows = rows()
    result.renderers = {"csv": as_csv, "json": _jsonl}
    result = _ops.with_clock(session, opts, log, result, ("time",), "each source", _ops.REGISTRY_ELSEWHERE,
                             "a Shimcache time is the file's last modified time, which a file copied here can have from "
                             "another computer")
    return norows.explained(session, result, lambda: looked)
