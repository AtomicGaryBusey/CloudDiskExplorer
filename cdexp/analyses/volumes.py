"""Whole-volume analyses, moved from ops.py with no change of behaviour (the owner's lifecycle choice of 2026-12-19: ops.py split into a module per analysis, a group at a time): zfs-history, nonzero-map, mft-search, free-search and pageranges. ops re-exports their names."""

from __future__ import annotations

from .. import bounded
from .. import cli
from .. import rawread
from ..winpath import sqlite_path
from ..ops import (FREE_SEARCH_COLUMNS, MFT_SEARCH_COLUMNS, MAX_NOT_LIVE_RANGES, MAX_NOT_LIVE_TYPED, NONZERO_COLUMNS, Result, ZFS_HISTORY_COLUMNS, _ns_text, _simple_result)


YEAR_10000 = 253402300800          # the first second Python's dates do not reach


def run_zfs_history(session, opts, log) -> Result:
    """A ZFS pool's history (zfs/history.py), as `zpool history -il` shows it: every zpool and zfs command run on the
    pool, with its time (UTC), host and uid, and ZFS's own internal events (the dataset, txg and detail of each)."""
    import json

    from ..zfs import history

    fs = getattr(session.volume, "fs", None)
    if session.volume.fs_type != "zfs" or getattr(fs, "pool", None) is None:
        raise SystemExit("zfs-history reads a ZFS dataset's volume (PART:zfsID): its pool's history")
    log(f"reading the history of {fs.pool.describe()}")
    problems: list[str] = []
    found = history.records(fs.pool.mos, problems)

    odd = 0
    rows = []
    for r in found:
        rest = dict(r)              # what no column shows stays here, and is shown in the detail

        def take(name, kind, limit=None):
            """The record's value of that name if it is what the name says it is; if not, it stays in the detail."""
            nonlocal odd
            value = rest.get(name)
            if type(value) is kind and (limit is None or 0 <= value < limit):
                return rest.pop(name)
            odd += name in rest
            return None

        seconds = take("history time", int, YEAR_10000)
        row = {"time": None if seconds is None else
               bounded.utc(seconds).strftime("%Y-%m-%dT%H:%M:%SZ"),
               "txg": take("history txg", int), "kind": "internal", "command": take("history command", str),
               "event": None, "detail": None, "dataset": take("dsname", str), "dataset_id": take("dsid", int),
               "hostname": take("history hostname", str), "uid": take("history who", int),
               "zone": take("history zone", str)}
        said = None
        if row["command"] is not None:
            row["kind"] = "command"
        elif "internal_name" in rest and (name := take("internal_name", str)) is not None:
            row["event"], said = name, take("history internal str", str)
        elif "ioctl" in rest and (name := take("ioctl", str)) is not None:
            row["event"] = f"ioctl {name}"          # a call a program made, as `zpool history -i` heads it
        elif "history internal event" in rest and (name := take("history internal event", int)) is not None:
            row["event"], said = f"event {name}", take("history internal str", str)     # before 2012: a number
        else:
            row["event"] = "unrecognized record"
        more = json.dumps(rest, ensure_ascii=False) if rest else None
        row["detail"] = " ".join(part for part in (said, more) if part) or said
        rows.append(row)
    if odd:
        problems.append(f"{odd} value(s) are not of the kind their name says (a time that is no date, a host that is "
                        f"no text): shown in the detail as they are")
    result = _simple_result("zfs-history", ZFS_HISTORY_COLUMNS, lambda result: iter(rows))
    commands = sum(1 for row in rows if row["kind"] == "command")
    result.summary.update(records=len(rows), commands=commands, internal=len(rows) - commands,
                          hosts=sorted({row["hostname"] for row in rows if row["hostname"]}))
    result.notes.extend(problems)
    result.notes.append(f"{len(rows)} record(s) of pool {fs.pool.name!r}: {commands} command(s) as typed, the rest "
                        f"ZFS's own events; times are UTC (the pool records seconds since 1970)")
    return result


def run_nonzero_map(session, opts, log) -> Result:
    """A map of the volume's non-zero ranges (nonzero.py): runs of at least min_run bytes, joined across shorter
    zero gaps, as offsets into the volume; any volume, with or without a file system, and no index needed (the MCP
    server's round r1109, carried over)."""
    from .. import nonzero, rawread

    def number(name, default):
        value = getattr(opts, name, None)
        if value is None or value == "":
            return default
        try:
            return rawread.parse_number(value, name)
        except ValueError as exc:
            raise SystemExit(str(exc))

    volume, disk = session.volume, session.disk
    start, min_run = number("start", 0), number("min_run", 1 << 20)
    granularity, max_runs = number("granularity", 4096), number("max_runs", 1000)
    place = volume.offset if volume.is_contiguous else None
    # --live: how much of each run is in live files' extents, so what is left is what no live file accounts for
    # (asked by the MCP server, 2026-11-12: its "bytes nothing accounts for" took the recovery jobs' runs off the
    # map, and had nothing to take live files off with). From the owner analysis's extent table, built here if
    # it is not there; it needs the volume's index, which the map alone does not.
    table, no_extents = None, False
    if getattr(opts, "live", False):
        from .. import owner

        table = owner.build(volume, session.index, log)
        import sqlite3

        db = sqlite3.connect(sqlite_path(table))
        try:
            located = db.execute("SELECT count(*) FROM extents").fetchone()[0]
        finally:
            db.close()
        if not located:
            # A reader that gives no file's place on the volume (APFS, here): every run would read "0 live", which
            # says the opposite of what is known (found 2026-11-12 on the APFS test image). Not given, and said.
            table, no_extents = None, True

    def prefetch(pieces):
        if place is not None and hasattr(disk, "prefetch_ranges"):
            disk.prefetch_ranges([(place + offset, length) for offset, length in pieces])

    try:
        found = nonzero.scan(volume.fh, volume.size, start, min_run, granularity, max_runs, log, prefetch)
        head = next(found)              # the options are checked before anything is read
    except ValueError as exc:
        raise SystemExit(f"nonzero-map: {exc}")

    live_total, cut_ranges = [0], [0]
    from .. import filetype

    def first_bytes(at: int, length: int) -> str | None:
        """What the bytes at `at` begin with, by the formats file-types knows (the MCP server's round r1218: the
        unplaced runs were untyped): a format's signature, "text", or None when nothing matches. A run starts at a
        non-zero block, which can begin with zero sectors (a volume that does not start on a block of the scan):
        those are skipped, and the match is said with where it is, "PNG image (at +3584)"."""
        try:
            volume.fh.seek(at)
            block = volume.fh.read(min(length, granularity))
        except (OSError, ValueError):
            return None
        skip = next((o for o in range(0, len(block), 512) if any(block[o:o + 512])), None)
        if skip is None:
            return None
        start, left = at + skip, length - skip

        def read(offset, n):
            n = max(0, min(n, left - offset))
            volume.fh.seek(start + offset)
            return volume.fh.read(n)
        try:
            found = filetype.identify(read, left)
        except (OSError, ValueError):
            return None
        if not found:
            return None
        return found["type"] + (f" (at +{skip})" if skip else "")

    def rows(result):
        item = head
        while True:
            if isinstance(item, dict):
                totals = item
                break
            offset, length = item
            in_live = gaps = gap_count = typed = None
            if table is not None:
                # where, not only how much: the parts of the run in no live file, as OFFSET+LENGTH of the volume
                # (asked by the MCP server, 2026-11-12: with the total alone its "not recovered and not live" was
                # a bound)
                spans = owner.live_spans(session.index, table, offset, offset + length)
                in_live = sum(end - begin for begin, end in spans)
                live_total[0] += in_live
                holes, at = [], offset
                for begin, end in spans + [(offset + length, offset + length)]:
                    if begin > at:
                        holes.append((at, begin - at))
                    at = max(at, end)
                gap_count = len(holes)
                cut_ranges[0] += max(0, gap_count - MAX_NOT_LIVE_RANGES)
                gaps = ";".join(f"{o}+{n}" for o, n in holes[:MAX_NOT_LIVE_RANGES])
                typed = ";".join(f"{o}+{n}: {kind}" for o, n in holes[:MAX_NOT_LIVE_TYPED]
                                 if (kind := first_bytes(o, n))) or None
            yield {"offset": offset, "length": length, "end": offset + length,
                   "disk_offset": place + offset if place is not None else None,
                   "first_bytes_type": first_bytes(offset, length), "live_bytes": in_live,
                   "not_live": gaps, "not_live_ranges": gap_count, "not_live_first_bytes": typed}
            item = next(found)
        result.summary.update(volume_size=volume.size, volume_disk_offset=place, scanned_from=start,
                              min_run=min_run, granularity=granularity, **totals)
        result.notes.append(
            f"bytes {start} to {totals['scanned_to']} of the volume's {volume.size}: {totals['runs']} non-zero "
            f"run(s) of at least {min_run} bytes, {totals['run_bytes']} bytes in all; a run joins non-zero "
            f"{granularity}-byte blocks across zero gaps shorter than {min_run} bytes, so it can hold zeros; "
            f"{totals['small_runs']} shorter run(s) ({totals['small_bytes']} bytes) are not listed. Offsets are the "
            f"volume's" + (f"; disk_offset adds its place on the disk, {place}" if place is not None else
                           " (it is not one range of the disk: no disk_offset)")
            + ". A zero block says only that its bytes are zero: unwritten, wiped, and a file's own zeros read "
              "alike. first_bytes_type is what a run's first bytes match among the formats file-types knows (a "
              "signature, or text), empty when none: it says what begins there, not what the whole run is"
            + (f"; not_live_first_bytes does the same for each of a run's first {MAX_NOT_LIVE_TYPED} not-live ranges "
               f"that match one, as OFFSET+LENGTH: TYPE" if table is not None else ""))
        if no_extents:
            result.summary.update(live=False, live_not_available=volume.fs_type or "no file system")
            result.notes.append(
                f"live_bytes is not given: no file of this volume could be located on it"
                + (f" (the {volume.fs_type} reader gives no file's place on the volume)" if volume.fs_type else
                   " (no file system was recognized)")
                + ", so which of a run's bytes are a live file's is not known. It is not that none are")
        if table is not None:
            import sqlite3

            db = sqlite3.connect(sqlite_path(table))
            try:
                unknown = int(dict(db.execute("SELECT key, value FROM meta")).get("unknown") or 0)
            finally:
                db.close()
            result.summary.update(live=True, live_bytes=live_total[0],
                                  not_live_bytes=totals["run_bytes"] - live_total[0], files_not_located=unknown,
                                  not_live_ranges_not_listed=cut_ranges[0])
            result.notes.append(
                f"live_bytes is how much of each run lies in the extents of live files (not deleted, by "
                f"the index): {live_total[0]} of the runs' {totals['run_bytes']} bytes, so "
                f"{totals['run_bytes'] - live_total[0]} are in no live file. Those are not all remnants: the file "
                f"system's own structures that are not files (boot sectors, bitmaps, inode tables, journals), "
                f"deleted files' data, the zero gaps a run joins across, and (except on NTFS, UDF, ext and XFS, where "
                f"they count as live) folders' own blocks are among them. A file's blocks count whole, so the "
                f"slack after its end is in the live figure, and so are zeros a file holds"
                + ". not_live lists each run's parts in no live file as OFFSET+LENGTH of the volume, joined by ;"
                + (f" (the first {MAX_NOT_LIVE_RANGES} of a run: {cut_ranges[0]} more are counted in "
                   f"not_live_ranges and not listed; a narrower scan lists them)" if cut_ranges[0] else "")
                + (f". {unknown} file(s) of the index, deleted ones among them, could not be located (resident, "
                   f"compressed or damaged): a live one's bytes count as in no live file" if unknown else ""))
        if totals.get("bytes_not_stored"):
            result.notes.append(f"{totals['bytes_not_stored']} bytes were not read: the image never stored them (its "
                                f"own block map says so, or they are holes of a sparse file), so they read as zeros")
        if totals["truncated"]:
            result.notes.append(f"stopped at {totals['max_runs']} runs: scan on with start {totals['next_offset']} "
                                f"(--start, API start)")
        if totals["read_ended_early"]:
            result.notes.append(f"warning: the read ended early, at byte {totals['scanned_to']} of the volume's "
                                f"{volume.size}: the rest was not looked at, and is not shown to be zero")

    return _simple_result("nonzero-map", NONZERO_COLUMNS, rows)


MFT_SEARCH_TIMES = ("created", "modified", "changed", "accessed", "fn_created", "fn_modified", "fn_changed", "fn_accessed")


def run_mft_search(session, opts, log) -> Result:
    """The FILE records of an NTFS volume, looked for over all of it (mftsearch.py): for a volume whose $MFT is lost, and
    for what an older $MFT left on one that opens, whose own $MFT is not listed again. Any volume, no index needed."""
    import sqlite3

    from .. import mftsearch

    volume, disk = session.volume, session.disk
    place = volume.offset if volume.is_contiguous else None

    def prefetch(pieces):
        if place is not None and hasattr(disk, "prefetch_ranges"):
            disk.prefetch_ranges([(place + offset, length) for offset, length in pieces])

    def rows(result):
        log(f"reading all of volume {cli._printable(volume.label)}, {volume.size} bytes ({volume.size / 2**30:.1f} GiB), but "
            f"for what its image never stored: from a remote disk that is as much to fetch")
        try:
            with mftsearch.opened(volume, cli.CACHE, log, prefetch) as search:
                search.scan()
                counts: dict = {"paths_whole": 0, "paths_not_whole": 0, "paths_through_pieces": 0}
                for row in search.rows():
                    counts["paths_whole"] += row["path_whole"] is True
                    counts["paths_not_whole"] += row["path_whole"] is False
                    counts["paths_through_pieces"] += "another piece" in (row["path_note"] or "")
                    yield {**row, "disk_offset": place + row["offset"] if place is not None else None,
                           **{name: _ns_text(row[name]) for name in MFT_SEARCH_TIMES}}
                _mft_search_said(result, volume, place, search, counts)
        except sqlite3.OperationalError as exc:
            raise SystemExit(f"mft-search: the records found could not be kept in {cli.CACHE}: {exc}")

    return _simple_result("mft-search", MFT_SEARCH_COLUMNS, rows)


def _mft_search_said(result, volume, place, search, counts: dict) -> None:
    """The summary and notes of a search that has given its rows."""
    totals, known, pieces = search.totals, search.known, search.pieces()
    result.summary.update(volume_size=volume.size, volume_disk_offset=place, **totals, **counts, largest_pieces=pieces,
                          cluster_size=known.cluster, formats=[_ns_text(at) for at in search._formats])
    notes, found = result.notes, totals["records"]
    if totals["stopped"]:
        notes.append(f"warning: stopped at byte {totals['searched_to']} of the volume's {volume.size}: {totals['stopped']}. "
                     f"What comes after was not searched")
    if totals["unread_bytes"]:
        notes.append(f"warning: {totals['unread_bytes']} bytes cannot be read, so records in them are not found: "
                     + ", ".join(f"{n} at byte {at}" for at, n in totals["unread_places"][:3])
                     + (" and more (unread_places)" if len(totals["unread_places"]) > 3 else "")
                     + (f"; {totals['in_unread']} place(s) that begin with FILE go on into them, and are not listed"
                        if totals["in_unread"] else ""))
    live = (f"; {totals['live_records']} in the volume's own $MFT are not listed: the index has them"
            if known.live is not None else "")
    if not found:
        notes.append(f"no FILE record found in the {totals['searched_to']} bytes searched{live}")
    else:
        notes.append(f"{found} FILE record(s) in {totals['pieces']} piece(s) of a table: {totals['in_use']} marked in use, "
                     f"{totals['not_in_use']} not{live}. A piece is records that follow each other with rising numbers. "
                     "The largest: " + "; ".join(
                         f"{p['records']} at byte {p['offset']}" + (f" (records {p['first_record']} to {p['last_record']})"
                                                                    if p["first_record"] is not None else "")
                         for p in sorted(pieces, key=lambda p: -p["records"])[:3]))
        notes.append("each row is one record as it was last written: in use says that it was then, not that the file is there "
                     "now. offset is the volume's, disk_offset the disk's; times are UTC")
        notes.append(f"{counts['paths_whole']} path(s) reach the root folder; {counts['paths_not_whole']} begin with the MFT "
                     f"record that is missing, and path_note says why"
                     + (f"; {counts['paths_through_pieces']} go through a record of another piece, which fits by its number, "
                        f"sequence and times but is not proved to be of the same table" if counts["paths_through_pieces"] else ""))
        notes.append("runs are BYTE+LENGTH of the volume, in the file's order: what the record said of its data. What lies there "
                     f"now may be another file's. Nothing is exported: `cdexp read -v {cli._printable(volume.label)} DISK BYTE LENGTH` "
                     f"gives a run's bytes")
        notes.append("place says what is known of where a record lies: " + (
            "$MFTMirr, $LogFile, or whether its clusters are in use or free (`cdexp owner` names the file)"
            if known.free is not None else "$MFTMirr by the boot sector, $LogFile by its own record where that was found; "
            "empty: not known, and the record may then lie in a file's data, such as a disk image's (largest_pieces has in_runs_of, "
            "the records found whose runs hold the piece)"))
        if any(p["records"] and p["first_record"] is not None for p in pieces):
            notes.append("copies counts the records found with the same number, and by_lsn compares their $LogFile sequence "
                         "numbers: the highest is the newest among those of one file system. A format starts the numbers again")
    if known.cluster is None:
        notes.append("the volume has no NTFS boot sector: the size of a cluster is a record's own where it tells it")
    if len(search._formats) > 1:
        notes.append(f"the records of system files were made at {len(search._formats)} times more than an hour apart, so there "
                     f"were as many formats, or another volume's records are among them: " + ", ".join(
                         str(_ns_text(at)) for at in search._formats[:5]))
    if totals["not_intact"]:
        notes.append(f"{totals['not_intact']} more place(s) begin with FILE and are not listed: no record, or one torn or "
                     f"overwritten, by its update sequence (the first are in not_intact_places)")
    if totals["bytes_not_stored"]:
        notes.append(f"{totals['bytes_not_stored']} bytes were not read: the image never stored them, so they read as zeros")
    notes.extend(known.notes)


def run_free_search(session, opts, log) -> Result:
    """A keyword search of a volume's free blocks or clusters only (freesearch.py)."""
    from .. import freesearch, searchcodes

    volume, disk, notes = session.volume, session.disk, []
    texts = list(getattr(opts, "text", None) or [])
    try:
        codecs, said_codecs = searchcodes.plan(session, texts, list(getattr(opts, "encoding", None) or []))
        regex, names, longest = freesearch.compile_patterns(texts,
                                                            list(getattr(opts, "hex", None) or []),
                                                            bool(getattr(opts, "ignore_case", False)), codecs)
    except ValueError as exc:
        raise SystemExit(f"free-search: {exc}")
    log("reading what the file system marks free")
    try:
        runs, block_of = freesearch.free_space(volume, notes)
    except ValueError as exc:
        raise SystemExit(f"free-search: {exc}")
    fh = volume.fs.fh if volume.fs_type == "ext" else volume.fh
    free = sum(length for _, length in runs)
    limit = getattr(opts, "max_bytes", None)
    log(f"{free >> 20} MiB of free space in {len(runs)} runs; "
        f"reading {min(free, limit) >> 20 if limit else free >> 20} MiB")
    place = getattr(volume, "offset", None) if getattr(volume, "is_contiguous", False) else None

    def prefetch(pieces):
        if place is not None and hasattr(disk, "prefetch_ranges"):
            disk.prefetch_ranges([(place + offset, length) for offset, length in pieces])

    def rows(result):
        count = 0
        for hit in freesearch.search(fh, runs, 1, regex, names, longest, prefetch, log,
                                     max_bytes=limit, notes=notes):
            count += 1
            yield {**hit, "block": block_of(hit["offset"]), "disk_offset": place + hit["offset"] if place is not None else None}
        result.summary.update(hits=count, free_bytes=free, runs=len(runs), encodings=["utf-8", "utf-16le", *codecs])
        result.notes.append(f"{count} hit(s) in the space the file system marks free; offset is the volume's, "
                            f"disk_offset the disk's; context shows the bytes around each hit as text, the hit in "
                            f"brackets. What the free space held is not always a deleted file's: "
                            + ("ext-deleted names deleted files and their blocks, and " if volume.fs_type == "ext" else "")
                            + "owner says what holds an offset now")
        result.notes += said_codecs + searchcodes.not_written(texts, codecs, names)
        result.notes.extend(notes)

    return _simple_result("free-search", FREE_SEARCH_COLUMNS, rows)


def run_pageranges(disk) -> Result:
    if disk.allocated is None:
        raise SystemExit("this source does not support Get Page Ranges")
    rows = [{"start": start, "end": end, "length": end - start} for start, end in disk.allocated]
    used = sum(r["length"] for r in rows)

    def as_text(rows, _summary):
        for r in rows:
            yield f"{r['start']}\t{r['end']}\t{r['length']}\n"

    result = Result("pageranges", [("start", "start"), ("end", "end"), ("length", "length")], rows,
                    {"txt": as_text}, {"written": used, "size": disk.size})
    result.notes.append(f"{len(rows)} ranges, {used / 2**30:.2f} GiB written of {disk.size / 2**30:.2f} GiB")
    return result
