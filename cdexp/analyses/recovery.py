"""Recovery analyses, moved from ops.py with no change of behaviour (the owner's lifecycle choice of 2026-12-19: ops.py split into a module per analysis, a group at a time): recycle-bin, fat-orphans, udf-history and burns. ops re-exports their names."""

from __future__ import annotations

from .. import bulkhash
from .. import bounded
from .. import ops as _ops
from ..unread import failed_because

from .. import cli
from .. import norows
from ..norows import Looked
from .. import onlyzeros
from .. import private
from .. import rawread
from collections import Counter
from pathlib import Path
import functools
import io
import json
import re
import struct
import time
from ..ops import (BURN_COLUMNS, BURN_GAP_SECONDS, BURN_QUEUE, BURN_STAGING, MAX_BIN_MEMBERS, MAX_BURN_AT_START, MAX_OTHER_NAMES, MAX_SHADOW_RECORDS, MAX_UDF_VERSIONS_SAID, ORPHAN_COLUMNS, RECYCLE_COLUMNS, Result, UDF_HISTORY_COLUMNS, _counting_unread, _csv_line, _jsonl, _run_columns, unread_in_runs)


def _reading_progress(log, total: int, what: str, total_bytes: int | None = None):
    """tick(done, bytes read) for a job's second phase, reading what a scan found: a line at most every 2 s, "read N of
    M WHAT, B bytes", which is the GUI job's progress and where its cancel is taken (the MCP server's round r1110b,
    item 6: fat-orphans and udf-history showed their scan's last line, "1 file entries", for minutes while the files
    found were typed and hashed)."""
    state = {"said": 0.0, "bytes": 0}

    def tick(done: int, more: int = 0, force: bool = False) -> None:
        state["bytes"] += more
        now = time.monotonic()
        if force or now - state["said"] >= 2:
            state["said"] = now
            # with the bytes there are to read, when the caller knows them before it starts: the entries are
            # uneven (one 14 MB file among hundreds of small ones), so a pace by entries misleads, and a client can
            # estimate from the bytes (the cdexp MCP server's estimate of a fat-orphans job, 2026-11-12)
            of = f" of {total_bytes}" if total_bytes is not None else ""
            log(f"read {done} of {total} {what} (phase 2 of 2), {state['bytes']}{of} bytes")
    return tick


def _with_zeros(contents: str, zeros, clusters: int | None = None) -> str:
    """A recovered file's `contents`, with what onlyzeros.Zeros saw of its bytes as they were hashed."""
    blank = zeros.said(clusters) if zeros is not None else ""
    return f"{contents}; {blank}" if blank else contents


MAX_BOOTS_SAID, MAX_BOOTS_LISTED = 8, 64     # boot sectors that place some, named in a note and in the summary: the rows name each
MAX_OUTSIDE = 2 << 30       # bytes outside the partitions that fat-orphans reads for an earlier format's boot sector, all of them
PART_OUTSIDE = 256 << 20    # where more are written there: the first of them


def _earlier_fats(session, places: list, log) -> tuple[dict | None, str | None]:
    """(diskcheck.earlier_fats for `places`, bytes of the volume; why they were not looked for, or None)."""
    from .. import diskcheck

    if not session.volume.is_contiguous:
        return None, "this volume's place on the disk is not one run"
    log("looking outside the partitions for the boot sector of an earlier FAT file system")
    try:
        found = diskcheck.earlier_fats(session.disk, [(session.volume.offset + at, named) for at, named in places], MAX_OUTSIDE,
                                       PART_OUTSIDE)
    except Exception as exc:                # the volume's own rows are given, whatever this meets
        return None, f"the space outside the partitions could not be read: {failed_because(exc)}"
    return found, None


def run_fat_orphans(session, opts, log) -> Result:
    """FAT: deleted directories no directory names any more, found by the "." entry at the start of a free cluster
    (fatdeleted.orphan_scan), with what each still lists. Reads the first 64 bytes of every free cluster."""
    import struct

    from .. import fatdeleted, filetype
    from ..index import _time

    if session.volume.fs_type != "fat":
        raise SystemExit("fat-orphans works on FAT volumes only")
    hashing = not getattr(opts, "no_hash", False)
    fs = session.volume.fs
    # Directories the index already reaches: the root, the live ones, and the deleted ones a directory still names.
    fat32 = getattr(fs.fat, "bits_per_entry", 0) >= 28
    known = {0: "/", getattr(fs.bpb, "BPB_RootClus", 0) or 0: "/"} if fat32 else {0: "/"}
    for ref, path, deleted, extra in session.index.db.execute(
            "SELECT ref, path, deleted, ntfs FROM entries WHERE kind = 'dir' AND ref IS NOT NULL"):
        if deleted:
            cluster = (json.loads(extra or "{}").get("fat_deleted") or {}).get("cluster")
        else:
            fs.fh.seek(ref)
            raw = fs.fh.read(32)
            # the high word (bytes 20-21) is FAT32's only: on FAT12 and FAT16 it is reserved (OS/2's EA index), and a
            # nonzero value there gave a wrong cluster, so the live folder went unknown (the engineering review's D-713)
            high = struct.unpack_from("<H", raw, 20)[0] if fat32 and len(raw) == 32 else 0
            cluster = high << 16 | struct.unpack_from("<H", raw, 26)[0] if len(raw) == 32 else None
        if cluster:
            known.setdefault(cluster, f"{path} (deleted)" if deleted else path)
    log("reading the FAT for free clusters")
    place = session.volume.offset if session.volume.is_contiguous else None
    stats: dict = {}
    scanned = list(fatdeleted.orphan_scan(fs, place, getattr(session.disk, "prefetch_ranges", None), log, stats))
    found = [(c, parent, entries) for c, parent, entries in scanned if c not in known]
    orphans = {c for c, _, _ in found}
    # An orphan another orphan still lists: its name is in that listing (the parent's own entry for it)
    named_in = {}
    for c, _, entries in found:
        for entry, _ in entries:
            if entry.is_directory() and entry.cluster in orphans and entry.cluster != c:
                named_in.setdefault(entry.cluster, (c, entry.name))
    parents = {c: parent for c, parent, _ in found}

    def folder_path(cluster, depth=0) -> str:
        """The orphan's path as far as it can be told: its name from the orphan that lists it, else a label."""
        if cluster in named_in and depth < 64:
            holder, name = named_in[cluster]
            return f"{folder_path(holder, depth + 1)}/{name}"
        parent = parents.get(cluster, 0)
        if parent in orphans and parent != cluster and depth < 64:
            base = folder_path(parent, depth + 1)
        else:
            base = known.get(parent, f"(cluster {parent}: no directory found there)")
        return f"{base.rstrip('/')}/(orphan@{cluster}: name lost)"
    result = Result("fat-orphans", [(c, c.replace("_", " ")) for c in ORPHAN_COLUMNS], [], {})

    def parent_name(cluster):
        if cluster in known:
            return known[cluster]
        return f"orphan@{cluster}" if cluster in orphans else f"cluster {cluster} (no directory found there)"

    earlier: dict = {}              # what _earlier_fats found, and why not

    def unplaced_rows():
        """The free clusters that hold a directory whose "." names another cluster: the directory and its entries,
        listed by name and time, with nothing read by the cluster numbers they record."""
        no_read = "not read: does not fit this volume's geometry, so where its clusters are cannot be told"
        if stats.get("unplaced"):
            earlier["found"], earlier["why_not"] = _earlier_fats(
                session, [(fatdeleted.cluster_offset(fs, c), named) for c, named, _ in stats["unplaced"]], log)
        boots = earlier.get("found")
        tried = len(boots["fitting"]) + len(boots["others"]) + boots["others"].dropped if boots else 0
        none_fits = (f"; {tried} boot sector(s) of earlier file systems, outside the partitions, were tried, and none has that "
                     "cluster here") if tried else ""
        fitting: dict = {}          # cluster size -> {the disk byte where the data area starts: the boot sector}
        for f in earlier["found"]["fitting"] if earlier.get("found") else ():
            fitting.setdefault(f["layout"]["cluster_size"], {})[f["offset"] + f["layout"]["data"]] = f
        for cluster, named, parent in stats.get("unplaced") or ():
            start = fatdeleted.cluster_offset(fs, cluster)
            here = f"/(unplaced directory at byte {start}: name lost)"
            fs.fh.seek(start)
            dot = fatdeleted.Deleted(fs, fs.fh.read(32), {"first_char": ".", "long_name": None,
                                                          "long_name_status": "none", "first_char_status": "kept"},
                                     start, False)
            entries = fatdeleted.unplaced_entries(fs, cluster)
            on_disk = session.volume.offset + start         # (looked up: one for each size a cluster can have)
            fit = [f for size, by_start in fitting.items() if (f := by_start.get(on_disk - (named - 2) * size)) is not None
                   and fatdeleted.fits(f, on_disk, named)]
            others = "".join(f" (or volume {v}, whose boot sector gives the same place)" for f in fit for v in f["alike"])
            unnamed = sum(f["alike"].dropped for f in fit)
            if unnamed:
                others += (f" (and {unnamed} more boot sectors that give the same place, not named here, one of which can be the real "
                           "one: `check-disk` lists the file systems it finds)")
            there = "; ".join(f"it is cluster {named} of the {f['fs']} file system whose boot sector is at byte {f['offset']} of the "
                              f"disk: open volume {f['volume']} for its files" for f in fit) + others
            why_not = (f"not read by this volume's geometry: it fits the earlier file system at volume "
                       f"{' or '.join(f['volume'] for f in fit)}{others}, where it can be read") if fit else no_read + none_fits
            yield {**dict.fromkeys(ORPHAN_COLUMNS), "directory": f"unplaced@{start}",
                   "parent": f"cluster {parent} of its own geometry", "name": "", "path": here, "kind": "dir",
                   "first_cluster": named, "data_offset": start,
                   "contents": f"does not fit this volume's geometry: its \".\" entry names cluster {named}, and it lies at "
                               f"this volume's cluster {cluster}; {len(entries)} entr"
                               f"{'y' if len(entries) == 1 else 'ies'} listed from it, none of whose contents "
                               + (f"are read here; {there}" if fit else "can be placed" + none_fits),
                   "name_from": "unrecoverable: no parent of it can be told; times from its own \".\" entry",
                   "created": cli._time_local(_time(dot, "ctime")), "modified": cli._time_local(_time(dot, "mtime")),
                   "accessed": cli._time_local(_time(dot, "atime")), "entry_offset": start}
            for entry, offset in entries:
                yield {**dict.fromkeys(ORPHAN_COLUMNS), "directory": f"unplaced@{start}",
                       "parent": f"cluster {parent} of its own geometry", "name": entry.name,
                       "path": f"{here}/{entry.name}", "kind": "dir" if entry.is_directory() else "file",
                       "size": entry.size, "first_cluster": entry.candidates[0], "contents": why_not,
                       "name_from": entry.recovery()["name_from"],
                       "created": cli._time_local(_time(entry, "ctime")),
                       "modified": cli._time_local(_time(entry, "mtime")),
                       "accessed": cli._time_local(_time(entry, "atime")), "entry_offset": offset}

    def rows():
        to_hash = None
        if hashing:         # what the files found hold, where their contents are readable: the bytes hashed below
            to_hash = sum(entry.size for _, _, entries in found for entry, _ in entries
                          if entry.cluster and entry.recovery()["contents"] == fatdeleted.READABLE)
        tick = _reading_progress(log, sum(len(entries) for _, _, entries in found), "entries of the directories found",
                                 to_hash)
        done, ends_wrong = 0, [0]
        tick(0, force=True)
        sizes = {c: len(entries) for c, _, entries in found}

        def dot_entry(cluster):
            """The folder's own "." entry, decoded as any entry is (its times), or None."""
            start = fatdeleted.cluster_offset(fs, cluster)
            try:
                fs.fh.seek(start)
                slot = fs.fh.read(32)
                return fatdeleted.Deleted(fs, slot, {"first_char": ".", "long_name": None}, start) \
                    if len(slot) == 32 else None
            except Exception:
                return None

        for cluster, parent, entries in found:
            here = folder_path(cluster)
            named = named_in.get(cluster)
            if named is None:
                # Its name and times were in its parent's entry for it, which no longer exists (a directory that
                # still named it, even deleted, would have put it in the index): "parent" is where it was. A folder
                # another orphan's entry names gets no row of its own: that entry's row is it, with its name and
                # times (the cdexp MCP server's round 22 counted each such folder twice).
                # Its times: its own "." entry's, which Windows writes when it makes the folder (the MCP server's
                # eval round r1205: they were left empty)
                dot = dot_entry(cluster)
                yield {"directory": f"orphan@{cluster}", "parent": parent_name(parent), "name": "", "path": here,
                       "kind": "dir", "size": None, "file_type": None, "type_mismatch": None, "sha256": None,
                       "end_check": None,
                       "data_runs": None, "unread_bytes": None, "first_cluster": cluster,
                       "data_offset": fatdeleted.cluster_offset(fs, cluster),
                       # pointing to its rows, as an entry's row does, with its folders counted (the MCP server's
                       # round r1221: "5 entries" matched to the 5 folder rows only by decoding its bytes)
                       "contents": f"directory of {len(entries)} entr{'y' if len(entries) == 1 else 'ies'}"
                                   + (f" ({sum(e.is_directory() for e, _ in entries)} of them folders)"
                                      if any(e.is_directory() for e, _ in entries) else "")
                                   + f", listed as the rows of orphan@{cluster}",
                       "name_from": "unrecoverable: no entry in its parent names it any more"
                       + ("; times from its own \".\" entry" if dot is not None else ""),
                       "created": cli._time_local(_time(dot, "ctime")) if dot is not None else None,
                       "modified": cli._time_local(_time(dot, "mtime")) if dot is not None else None,
                       "accessed": cli._time_local(_time(dot, "atime")) if dot is not None else None,
                       "entry_offset": fatdeleted.cluster_offset(fs, cluster)}
            for entry, offset in entries:
                done += 1
                tick(done)
                recovery = entry.recovery()
                start = fatdeleted.cluster_offset(fs, entry.cluster) if entry.cluster else None
                runs = [(start, entry.size)] if recovery["contents"] == fatdeleted.READABLE and start else []
                kind, digest, zeros = {"file_type": None, "type_mismatch": None}, None, None
                ends, short = None if entry.is_directory() else "not checked: contents not read", ""
                if runs:   # read where the entry says, as one contiguous run (an assumption: see contents)
                    read, pieces = filetype.runs_reader(fs.fh, runs, entry.size)
                    kind = filetype.describe(entry.name, read, entry.size)
                    ends = filetype.end_check(read, entry.size)
                    ends_wrong[0] += ends.startswith("does not end")
                    short = filetype.not_all_held(filetype.runs_held(fs.fh, runs, entry.size), entry.size)
                    if hashing:
                        sha, zeros = bulkhash.sha256(), onlyzeros.Zeros(fs.cluster_size)
                        for data in onlyzeros.passing(pieces(), zeros):
                            sha.update(data)
                            tick(done, len(data))
                        digest = sha.hexdigest()
                yield {"directory": f"orphan@{cluster}", "parent": parent_name(parent), "name": entry.name,
                       "path": f"{here}/{entry.name}",
                       "kind": "dir" if entry.is_directory() else "file", "size": entry.size, **kind, "sha256": digest,
                       "end_check": ends,
                       "data_runs": ";".join(f"{o}+{n}" for o, n in runs) or None,
                       "unread_bytes": unread_in_runs(session, runs) if runs else None,
                       "first_cluster": entry.cluster if entry.cluster is not None else
                       "|".join(map(str, entry.candidates[:16])),
                       # Where `cdexp read -v LABEL DATA_OFFSET SIZE` finds the contents (as one contiguous run)
                       "data_offset": fatdeleted.cluster_offset(fs, entry.cluster) if entry.cluster else None,
                       "contents": f"directory of {sizes[entry.cluster]} entr"
                                   f"{'y' if sizes[entry.cluster] == 1 else 'ies'}, listed as the rows of "
                                   f"orphan@{entry.cluster}"
                       if entry.is_directory() and entry.cluster in orphans else
                       "; ".join(filter(None, (_with_zeros(recovery["contents"], zeros,
                                                           -(-entry.size // fs.cluster_size)), short))),
                       "name_from": recovery["name_from"] + (f"; in {recovery['read_in']}" if entry.continued else ""),
                       # FAT's local times, no zone recorded: no Z, so no timeline reads them as UTC
                       "created": cli._time_local(_time(entry, "ctime")),
                       "modified": cli._time_local(_time(entry, "mtime")),
                       "accessed": cli._time_local(_time(entry, "atime")), "entry_offset": offset}
        yield from unplaced_rows()
        unplaced = stats.get("unplaced") or []
        fsinfo = fatdeleted.fsinfo_free(fs)
        # A quick format writes new FATs and a new, empty root over the old data area: the old directories stay in
        # free clusters, and the root names nothing, not even deleted entries. Deleting the files instead leaves
        # their entries in the root, marked deleted. (Whether an orphan's own entries are marked deleted tells
        # nothing: Windows 11 left a deleted folder's file entry unmarked, winorph.vhd.) Said where it holds (the
        # cdexp MCP server's round 28), as consistent with a reformat, not proof.
        total_clusters = fatdeleted.data_clusters(fs) - 2
        used = total_clusters - (stats.get("free") or 0) - (stats.get("impossible") or 0)
        live, deleted_names = session.index.db.execute(
            "SELECT SUM(deleted = 0), SUM(deleted != 0) FROM entries WHERE path != '/' AND path NOT LIKE "
            "'/System Volume Information%'").fetchone()
        live, deleted_names = live or 0, deleted_names or 0
        quick_format = bool(found and live <= 2 and not deleted_names and used <= max(16, total_clusters // 1000))
        # as fields, not only words in a note (the MCP server's round r1220: one 1,500-character paragraph mixing the
        # counts, the caveats and how to read on)
        result.summary.update(live_entries=live, deleted_entries=deleted_names, clusters_in_use=used,
                              clusters_total=total_clusters, consistent_with_quick_format=quick_format)
        if quick_format:
            result.notes.append(
                f"{len(found)} directories of earlier files remain in free clusters, while the live file system is "
                f"all but empty ({live} entries, {used} of {total_clusters} clusters in use) and holds no deleted "
                f"entries: what a quick format leaves (new FATs and an empty root over the old data). Deleting the "
                f"files would have left their entries in the root, marked deleted. Consistent with the volume "
                f"reformatted, not proof (a root and FATs rewritten some other way would look alike)")
        if not found and not unplaced and live <= 2 and not deleted_names:
            # Nothing left to recover from by directory: the root names nothing, not even deleted entries, and no
            # free cluster begins a directory (the MCP server's eval round r1205 asked for this said, not inferred
            # from an empty result)
            why = ["the root names nothing, not even deleted entries (zeroed, or a new one written over it)",
                   "no free cluster begins a directory's \".\" entry"]
            if stats.get("impossible"):
                why.append(f"{stats['impossible']} FAT entries are overwritten, so even where clusters were chained "
                           f"the chain is gone")
            # Not a bare "`carve`": it is a command of the CLI only, no analysis of the GUI or its API (the MCP
            # server's round r1212); free-search reads FAT since 2026-12-22
            result.notes.append("recovery by directory is unlikely here: " + "; ".join(why) + ". Files may still be "
                                "in the free space with no name or folder, found only by their contents: `cdexp carve` "
                                "(PhotoRec) carves them on the command line; through the GUI's API, which has no "
                                "carver, free-search looks in it for text or a file type's signature (hex): export the "
                                "range found")
            result.summary["recovery_unlikely"] = True
        if stats.get("continued"):
            result.notes.append(f"{stats['continued']} orphaned directories fill their first cluster: the free clusters "
                                f"after each that look like a directory's middle (past at most "
                                f"{fatdeleted.MAX_GAP} of something else) were read as its next; its FAT chain was "
                                f"freed, so that is an assumption, and their rows say so in name_from")
        result.summary.update(orphaned_directories=len(found), free_clusters=stats.get("free"),
                              free_clusters_read=stats.get("checked"), directories_found=len(scanned),
                              directories_reachable=len(scanned) - len(found), fsinfo_free_clusters=fsinfo,
                              impossible_fat_entries=stats.get("impossible"),
                              fat_copies_differ=stats.get("copies_differ"))
        if unplaced:
            listed = len(unplaced)
            more = unplaced.dropped
            geometries = fatdeleted.geometries([(fatdeleted.cluster_offset(fs, c), named) for c, named, _ in unplaced], place)
            result.summary.update(unplaced_directories=listed + more, unplaced_geometries=[
                {"cluster_size": size, "data_start": start, "directories": n} for size, start, n in geometries])
            result.notes.append(
                f"{listed + more} more free cluster(s) begin with directory entries (\".\" and \"..\") whose \".\" "
                f"names another cluster: directory-shaped, but not of this volume's geometry, the only one tried"
                + (f"; the first {listed} are listed, {more} are not" if more else "")
                + ". Their rows (unplaced@BYTE) give names, sizes and times; nothing is read by the cluster numbers "
                  "they record. A format with another cluster size or data start leaves such directories, and so does "
                  "a directory's cluster copied elsewhere. Only each cluster's start was looked at, so one that begins inside "
                  "a cluster of this volume is not found")
            # beside the other geometries' data_start: which of them is this volume's (the MCP server's round r1232)
            own = {"cluster_size": fs.cluster_size, "data_start": fs.first_data_sector * fs.sector_size}
            result.summary["volume_geometry"] = own
            result.notes.append(
                f"this volume's own data area starts at byte {own['data_start']} of it, with clusters of {own['cluster_size']} bytes; "
                "data_start in unplaced_boot_sectors and unplaced_geometries is where another file system's starts, from the same byte")
            tried, why_not = earlier.get("found"), earlier.get("why_not")
            boots = [*tried["fitting"][:MAX_BOOTS_LISTED], *tried["others"]] if tried else []
            uncounted = (max(0, len(tried["fitting"]) - MAX_BOOTS_LISTED), tried["others"].dropped) if tried else (0, 0)
            result.summary["unplaced_boot_sectors"] = None if tried is None else [
                {"offset": f["offset"], "fs": f["fs"], "volume": f["volume"], "cluster_size": f["layout"]["cluster_size"],
                 "data_start": f["offset"] + f["layout"]["data"] - session.volume.offset, "directories": f["directories"],
                 "alike": [*f["alike"]] if "alike" in f else [], "alike_more": f["alike"].dropped if "alike" in f else 0}
                for f in boots]
            result.summary["unplaced_boot_sectors_more"] = None if tried is None else {
                "fitting": uncounted[0], "others": uncounted[1], "bytes_not_looked_at": tried["not_looked"]}
            said = [f"the {f['fs']} one at byte {f['offset']} of the disk places {f['directories'] or 'none'} of the {listed} listed"
                    + (f": volume {f['volume']} opens it, with those folders' files" if f["directories"] else
                       " (tried, and does not fit)") for f in boots[:MAX_BOOTS_SAID]]
            if len(boots) > MAX_BOOTS_SAID:
                said.append(f"{len(boots) - MAX_BOOTS_SAID} more are in summary.unplaced_boot_sectors")
            said += [f"{n} more boot sector(s) that {what} are counted, not named" for n, what in zip(
                uncounted, ("place some (the rows name them)", "place none (each tried)")) if n]
            unnamed = sum(f["alike"].dropped for f in tried["fitting"]) if tried else 0
            if unnamed:
                said.append(f"{unnamed} more give the same places as those named (alike_more; the rows say which)")
            if tried and tried["unread"]:
                said.append(f"{tried['unread']} bytes there could not be read, so one can have been missed")
            if tried and tried["not_looked"]:
                said.append(f"{tried['not_looked']} bytes written outside the partitions, from byte {tried['from']} of the disk on, were not "
                            f"looked at, so one can be there: `check-disk` reads them all")
            result.notes.append("earlier file systems' boot sectors (outside the partitions): " + (
                f"not looked for: {why_not}" if tried is None else
                ("" if boots else "none of a FAT file system was found" + ("; " if said else "")) + "; ".join(said)))
            result.notes.append("the geometry of those directories: " + ("; ".join(
                f"{n} that name different clusters lie where a file system with clusters of {size} bytes, whose data area starts "
                f"at byte {start} of this volume, has them" for size, start, n in geometries)
                + ". Most likely an earlier format's, the more so the more of them agree; an inference, and nothing was read by "
                  "it (summary.unplaced_geometries)" if geometries else
                "no two that name different clusters agree on one (FAT's cluster sizes, 512 bytes to 256 KiB, were tried), so "
                "none can be told"))
        else:
            result.summary.update(unplaced_directories=0, unplaced_geometries=[], unplaced_boot_sectors=[],
                                  unplaced_boot_sectors_more={"fitting": 0, "others": 0})
        impossible = stats.get("impossible") or 0
        result.notes.append(f"searched {stats.get('checked', 0)} clusters (the first 64 bytes of each): the "
                            f"{stats.get('free', 0)} the first FAT marks free"
                            + (f" and the {impossible} whose entries hold impossible values" if impossible else "")
                            + f"; {len(scanned)} begin a directory, {len(scanned) - len(found)} of them still "
                            f"reachable from the tree")
        if impossible:
            result.notes.append(
                f"{impossible} FAT entries (clusters {stats['impossible_first']} to {stats['impossible_last']}) hold "
                f"values no FAT writes (not free, a cluster number, the bad mark or an end mark): that part of the "
                f"FAT appears overwritten by other data (a file system made later over this one, say, or damage), "
                f"so it no longer "
                f"says whether those clusters were in use; they were searched too, and entries there that happen "
                f"to hold a possible value cannot be told apart")
        if fsinfo is not None and fsinfo != stats.get("free"):
            result.notes.append(
                f"FSInfo says {fsinfo} clusters are free, the first FAT {stats.get('free')}: "
                + (f"the FAT has {fsinfo - stats['free']} fewer; the {impossible} overwritten entries account for "
                   f"{min(impossible, fsinfo - stats['free'])} of them"
                   + (f", and the other {fsinfo - stats['free'] - impossible} may be overwritten entries that happen "
                      f"to hold a possible value (or FSInfo may be stale)" if fsinfo - stats["free"] > impossible
                      else "")
                   if impossible and fsinfo > stats["free"] else
                   "FSInfo's count is a hint the writer updates when it can (on a clean unmount), so it can be "
                   "stale; the FAT is what the search goes by"))
        if stats.get("copies_differ"):
            result.notes.append(f"the second FAT differs from the first in {stats['copies_differ']} entries (the "
                                f"search goes by the first)")
        nested = sum(1 for c, _, _ in found if c in named_in)
        result.summary.update(orphans_with_own_row=len(found) - nested, orphans_named_by_another=nested)
        result.notes.append(f"{len(found)} orphaned directories (deleted, and named by no directory still on the "
                            f"volume): {len(found) - nested} with a row each of its own (name empty), {nested} named "
                            f"by one of those, given in its entry's row there (summary.orphans_with_own_row and "
                            f"orphans_named_by_another)")
        result.notes.append(f"how an orphan is read: from its first cluster, and on from it when that is full (its FAT "
                            f"chain was freed: see the note on that). An "
                            f"orphan's own name and times were in its parent's entry for it: another orphan that "
                            f"lists it gives them, in its entry's row there (whose contents names the orphan@CLUSTER its "
                            f"own entries are under; it has no row of its own), else they are lost and `path` says "
                            f"so; `parent` (from its \"..\" entry) is where it was, `directory` (orphan@CLUSTER) "
                            f"only a label")
        result.notes.append("times are the writer's local time, as FAT records them (no zone)")
        result.summary["files_not_ending_as_their_type"] = ends_wrong[0]
        result.notes.append("end_check: whether a readable file's bytes, taken as one contiguous run of its recorded "
                            "size, end as their type does (JPEG, PNG, GIF, PDF, ZIP and the formats made of one). One "
                            "that does not may be fragmented, so wrong from some point on, or partly overwritten, or "
                            "have bytes its writer put after the end; one that does is not thereby whole in the middle")
        result.notes.append("a readable file's sha256 is in its row (unless hashing is off); its data_runs are volume "
                            f"byte OFFSET+LENGTH ranges, read with {rawread.how_to_read()}")

    def as_csv(rows, _summary):
        yield _csv_line(ORPHAN_COLUMNS)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in ORPHAN_COLUMNS])

    result.rows = _counting_unread(session, result, rows())
    result.renderers = {"csv": as_csv, "json": _jsonl}
    return result


MAX_LOGFILE = 128 << 20         # $LogFile read for what recycled folders held; the usual one is 64 MiB or less
MAX_FOLDER_SLACK = 4 << 20      # of one recycled folder's index, looked at for names it once held
MAX_SLACK_READ = 64 << 20       # and of all of them


def run_recycle_bin(session, opts, log) -> Result:
    """The Recycle Bin's records (recyclebin.py): every INFO2 and $I file the index has, live or deleted, with what
    each says was deleted, where from and when, and whether the item itself is still beside it."""
    from .. import binfolders, files, recyclebin

    index = session.index
    missing: list = []
    if getattr(opts, "path", None):
        # Named files and folders: records anywhere (the cdexp MCP server's round 12 asked for loose $I files: ones
        # copied out of the bin, or carved and saved); a file named directly is decoded whatever its name
        found, missing = _ops._artifact_files(session, opts, None, recyclebin.record_name)
        candidates = [row for _, row in sorted(found.items())]
    else:
        candidates = [row for row in index.db.execute(
            "SELECT * FROM entries WHERE kind = 'file' AND (name = 'INFO2' COLLATE NOCASE OR name LIKE '$I%')")
            if recyclebin.INFO2_NAME.match(row["path"]) or recyclebin.I_NAME.match(row["path"])]
    log(f"reading {len(candidates)} Recycle Bin record file(s)")
    problems = []
    shadow_files = [0]          # records read that only a shadow copy has

    def read(row, limit):
        if (row["size"] or 0) > limit:
            raise ValueError(f"{row['size']} bytes: larger than any such file ({limit})")
        return recyclebin.within(files.stream(session.volume, session.disk, row), limit)

    def present(path):
        found = index.lookup_all(path, case_insensitive=session.case_insensitive)
        live = [r for r in found if not r["deleted"]]
        chosen = (live or found or [None])[0]
        if chosen is None:
            return None
        return chosen["kind"] + (" (deleted)" if chosen["deleted"] else "")

    shadows: list | None = None

    def shadow_volumes() -> list:
        """(label, volume) of this NTFS volume's shadow copies (none for another file system, or a shadow copy)."""
        nonlocal shadows
        if session.volume.fs_type != "ntfs" or "@vss" in session.volume.label:
            return []
        if shadows is None:
            from ..disk import get_volume, shadow_copies

            shadows = []
            try:
                every = shadow_copies(session.volume.fh)
                found = every[:_ops.MAX_SHADOW_LOOKUPS]
                if len(every) > _ops.MAX_SHADOW_LOOKUPS:     # standards item 6: a cap met is said, not silent
                    journal_notes.append(f"{len(every)} shadow copies: only the first {_ops.MAX_SHADOW_LOOKUPS} were "
                                         f"searched for items not on the volume")
            except Exception:              # no shadow copies to look in: the item is just not on the volume
                found = []
            for number, _created, _store in found:
                label = f"{session.volume.label}@vss{number}"
                try:
                    shadows.append((label, get_volume(session.disk, label, getattr(session, "keys", None) or {})))
                except Exception as exc:        # the records only it has are not looked for
                    problems.append(f"shadow copy {label}: {cli._printable(failed_because(exc))}")
        return shadows

    def in_shadows(path) -> list[str]:
        """The shadow copies of this NTFS volume holding `path`, each with what it is there: an item gone from the
        volume may still be in one (the cdexp MCP server's agent found the Data Leakage PC's by listing 1@vss1)."""
        found = []
        for label, volume in shadow_volumes():
            try:
                record = volume.fs.mft.get(path.lstrip("/"))
            except Exception:
                continue
            found.append(f"{label}:{path} ({'a folder' if record.is_dir() else 'a file'})")
        return found

    removals: dict | None = None    # (folder segment, contents name) -> (time, how, restored?) from the change journal
    other_names: dict = {}          # the same key -> {a name of the file outside the bin: last seen}, while it lay there
    journal_notes: list = []
    bin_folders: dict = {}          # the same key -> (segment, sequence), for the names the journal says are folders'
    journal_failed = [False]
    journal_lost = [False]          # some of it is on sectors nobody read: what it does not show can have been there

    def journal_removals() -> dict:
        """When each item's contents left the bin, from the change journal (NTFS), read once and only when an item's
        contents are gone: its FILE_DELETE (emptied, or deleted from the bin) or a rename out of the bin (restored, or
        moved out). The cdexp MCP server's eval runs of 2026-11-04 asked for the purge time; no record file keeps it."""
        nonlocal removals
        if removals is not None:
            return removals
        removals = {}
        if session.volume.fs_type != "ntfs":
            return removals
        from .. import journal

        found = journal.look_for(session)
        if found:
            journal_notes.append(found)
        lost = _ops.change_journal_lost(session)
        journal_notes.extend(lost)
        journal_lost[0] = bool(lost)

        live = dict(index.db.execute("SELECT ref, path FROM entries WHERE deleted = 0 AND kind = 'dir' "
                                     "AND ref IS NOT NULL"))
        # each record's path from its folders' names at that time (a folder renamed or deleted since keeps the name it
        # had then: on the Data Leakage PC, Desktop/temp was renamed by the wiper before it was deleted)
        paths = journal.Paths(getattr(session.volume, "fs", None), live)
        pending: dict = {}
        in_bin: dict = {}           # file ref -> key, from its first record under a contents name until it leaves
        capped = False
        log("reading the change journal for when the Recycle Bin's items left it")
        try:
            for record in journal.read(session.volume, session.disk, log, Counter()):
                paths.learn(record)
                name = (record.name or "").lower()
                # Another name of a file in the bin, while it lies there: a hard link outside the bin (the MCP
                # server's round r1205, item 11: on the Data Leakage PC, $RKXD1U3.jpg's file also stood as
                # Desktop/temp/Chrysanthemum.jpg, renamed seven to nine times by a wiper before the bin was emptied,
                # and the recycle-bin row said "file (deleted)" alone where the journal's lifecycle said otherwise)
                held = in_bin.get(tuple(record.ref))
                moving_out = bool(record.reason & 0x2000 and record.ref in pending)   # a restore: not another name
                # in the bin or not by the path alone, never the name, which a file can be given (the commit security
                # review of fdb51c4f: a hard link outside the bin named $R... was passed over); an unresolved path is kept
                if held is not None and not moving_out:
                    where = paths.path(record) or f"{record.name} (in folder @{record.parent[0]})"
                    if not where.lower().startswith(("/$recycle.bin/", "/recycler/", "/recycled/")):
                        names = other_names.setdefault(held, {})
                        if where in names or len(names) < MAX_OTHER_NAMES:
                            names[where] = cli._time_full(record.time) if record.time is not None else None
                if record.reason & 0x2000 and record.ref in pending:          # RENAME_NEW_NAME: where it went
                    key, when, usn = pending.pop(record.ref)
                    in_bin.pop(tuple(record.ref), None)
                    folder = live.get(record.parent[0])
                    to = f"{folder.rstrip('/')}/{record.name}" if folder else f"{record.name} (in folder @{record.parent[0]})"
                    if to.startswith(journal.DELETED_FOLDER + "/"):
                        # Windows 10 and later delete a file by renaming it there first, under a name of digits: it
                        # read "renamed out of the bin ...: restored, or moved out", with purged false
                        removals[key] = (when, f"purged: the change journal's rename of it into {journal.DELETED_FOLDER} "
                                               f"(USN {usn}), how Windows 10 and later delete: the bin emptied, or the "
                                               f"item deleted from it", False)
                    elif not to.lower().startswith(("/$recycle.bin/", "/recycler/", "/recycled/")):
                        removals[key] = (when, f"renamed out of the bin to {cli._printable(to)} (the change "
                                               f"journal's RENAME records, USN {usn}): restored, or moved out", True)
                    continue
                if not (name.startswith("$r") or re.match(r"d[a-z]\d", name)):
                    continue
                if len(removals) >= _ops.MAX_BIN_NAMES:
                    capped = True
                    continue
                key = (record.parent[0], name)
                if record.attributes & journal.DIRECTORY and paths._live_seq(record.parent[0]) in (
                        None, record.parent[1]) and (key in bin_folders or
                                                              len(in_bin) + len(bin_folders) < 2 * _ops.MAX_BIN_NAMES):
                    bin_folders[key] = tuple(record.ref)
                if not record.reason & 0x200 and len(in_bin) < _ops.MAX_BIN_NAMES:
                    in_bin.setdefault(tuple(record.ref), key)
                if record.reason & 0x200:                                     # FILE_DELETE
                    in_bin.pop(tuple(record.ref), None)
                    removals[key] = (record.time, f"purged: the change journal's FILE_DELETE of {cli._printable(record.name)} "
                                                  f"(USN {record.usn}): the bin emptied, or the item deleted from it",
                                     False)
                elif record.reason & 0x1000:                                  # RENAME_OLD_NAME
                    if len(pending) < _ops.MAX_BIN_NAMES:
                        pending[record.ref] = (key, record.time, record.usn)
                    else:
                        capped = True
        except Exception as exc:     # no journal (turned off, or deleted), or one cut short: say so, apart
            journal_failed[0] = True
            journal_notes.append(f"the change journal could not be read for when items left the bin, so removed is "
                                 f"empty from where it stopped: {cli._printable(failed_because(exc))}")
        if capped:
            journal_notes.append(f"more than {_ops.MAX_BIN_NAMES} Recycle Bin names in the change journal: the rest were not "
                                 f"followed, so removed may be empty for items that did leave the bin")
        return removals

    def removal_of(contents, kind: str):
        """(time, how, restored) for contents that are gone, or (None, None, None)."""
        if not contents or kind in ("file", "dir"):
            return None, None, None
        key = key_of(contents)
        found = journal_removals().get(key) if key else None
        return found if found else (None, None, None)

    def key_of(contents) -> tuple | None:
        """(the bin folder's segment, the item's name in lower case), as the journal's passes know an item."""
        folder, name = contents.rsplit("/", 1)
        here = [r for r in index.lookup_all(folder, case_insensitive=session.case_insensitive)
                if r["kind"] == "dir" and not r["deleted"] and r["ref"] is not None]
        return (here[0]["ref"], name.lower()) if here else None

    followed: dict | None = None    # key -> binfolders.Folder, every recycled folder the journal names
    unfollowed: set = set()         # those past binfolders.MAX_FOLDERS
    logged: dict | None = None      # what $LogFile shows taken out of folders (binfolders.taken_out)
    log_unread = [""]               # why it was not read
    log_partly = [""]               # what is missing from it
    log_damage: list = []           # and that as numbers (logfile.Log.damage), once it was read
    log_missing: list = []          # and the LSNs that can have had (logfile.Log.missing)
    held_once: dict = {}            # once_held's answers
    slack_left = [MAX_SLACK_READ]   # bytes of index it may still read

    def folder_in_journal(key):
        """What the change journal shows of a recycled folder's files (binfolders.Folder), None where it does not name
        the folder. All of them in one more pass, made only when some folder's own record and contents do not say."""
        nonlocal followed
        if followed is not None:
            return followed.get(key)
        followed = {}
        journal_removals()
        if not bin_folders or journal_failed[0]:
            return None
        from .. import journal

        # the folders a record of the bin names, only: when each was recycled, None where that is not read here
        times: dict = {}

        def names(where, when=None):
            key = key_of(where) if where else None
            if key in bin_folders and key not in unfollowed:
                if key in times or len(times) < binfolders.MAX_FOLDERS:
                    times[key] = when if when is not None else times.get(key)
                else:
                    unfollowed.add(key)
        again = recyclebin.Reader(lambda row: files.stream(session.volume, session.disk, row))
        for row in candidates:
            try:
                items, _ = recyclebin.parse_record(row["name"], again.read(row))
            except recyclebin.PastBudget:
                journal_notes.append(f"folder_was_empty: record files past {recyclebin.MAX_RECORD_BYTES >> 20} MiB were not "
                                     f"read again for when their folders were recycled: where the journal has no move of "
                                     f"such a folder, it says it cannot be told")
                break
            except Exception:           # said where its own row is read
                continue
            for item in items:
                names(recyclebin.contents_name(item, row["path"]), item.deleted_ns)
        for path, _, _ in () if getattr(opts, "path", None) else shadow_records():
            if recyclebin.I_NAME.match(path):
                folder, name = path.rsplit("/", 1)
                names(f"{folder}/$R{name[2:]}")
        if unfollowed:
            journal_notes.append(f"folder_was_empty: the files of the first {binfolders.MAX_FOLDERS} recycled folders are "
                                 f"followed in the change journal; for {len(unfollowed)} more it says it cannot be told")
        paths = journal.Paths(getattr(session.volume, "fs", None), dict(index.db.execute(
            "SELECT ref, path FROM entries WHERE deleted = 0 AND kind = 'dir' AND ref IS NOT NULL")))

        def records():
            for record in journal.read(session.volume, session.disk, lambda m: None, Counter()):
                paths.learn(record)
                yield record
        log("reading the change journal for what recycled folders held")
        room = binfolders.Room(binfolders.MAX_CHILDREN)
        wanted = {bin_folders[k]: binfolders.Folder(k, k[1], when, room=room) for k, when in times.items()}
        try:
            binfolders.follow(records(), wanted, lambda parent: paths.directory(tuple(parent)) == journal.DELETED_FOLDER)
        except Exception:               # cut short: what was not read could change every answer
            journal_failed[0] = True
            return None
        followed = {folder.key: folder for folder in wanted.values()}
        return followed.get(key)

    def in_logfile(segment, name) -> list[str]:
        nonlocal logged
        if logged is None:
            from .. import logfile

            logged = {}
            try:
                fs = session.volume.fs
                log("reading $LogFile for what recycled folders held")
                fh = fs.mft.get("$LogFile").open()
                if fh.seek(0, 2) > MAX_LOGFILE:         # a log cut short has no newest records
                    raise ValueError(f"it is larger than {MAX_LOGFILE >> 20} MiB")
                lfs = logfile.read(fh)
                log_damage[:] = [lfs.damage()]
                logged = binfolders.taken_out(logfile.operations(lfs, fs.cluster_size, fs._record_size))
                if lfs.partly():
                    log_partly[0], log_missing[:] = lfs.partly(), lfs.missing
                    journal_notes.append(f"of what recycled folders held, not all can be told by $LogFile: {log_partly[0]}")
                lost = _ops.journal_file_lost(session, "$LogFile", "ref", 2)
                if lost:
                    journal_notes.extend(lost)
                    log_partly[0] = "; ".join(filter(None, (log_partly[0], "some of it was not read when the image was made")))
                    log_missing.append((0, 1 << 64))
            except Exception as exc:
                log_damage[:] = [dict(logfile.NOT_READ)]
                log_unread[0] = cli._printable(failed_because(exc))
                journal_notes.append(f"$LogFile was not read for what recycled folders held: {log_unread[0]}")
        return logged.get((segment, name), [])

    def once_held(row) -> tuple[list[str], bool]:
        """(names a folder still on the volume, or its MFT record, held at some time: its index's slack, and deleted
        files whose record still names it as their folder; whether a limit left some). Neither says when they left it."""
        if row["id"] not in held_once:
            held_once[row["id"]] = _once_held(row)
        return held_once[row["id"]]

    def _once_held(row) -> tuple[list[str], bool]:
        names = [r[0] for r in index.db.execute(
            "SELECT name FROM entries WHERE parent_path = ? AND deleted = 1 ORDER BY name LIMIT 100", (row["path"],))]
        more = len(names) == 100
        if session.volume.fs_type == "ntfs" and not row["deleted"]:
            from .. import indexslack

            limit = indexslack.Limit(min(MAX_FOLDER_SLACK, slack_left[0]), 1000)
            try:
                sequence = session.volume.fs.mft.get(row["ref"]).header.SequenceNumber
                names += [hit.name for hit in indexslack.scan_directory(session.volume.fs, row["ref"], limit=limit)
                          if hit.parent_seq == sequence and hit.namespace != 2]
            except Exception:
                pass                    # an index that cannot be read shows nothing: nothing is said of it
            slack_left[0] -= limit.read
            more = more or limit.stopped
        return list(dict.fromkeys(names)), more

    def was_empty(item, contents, kind) -> str | None:
        """Whether a recycled folder was empty when it was deleted, and on what basis: "no: ...", "yes: ..." or "cannot
        be told: ..."; None for a file, and for an item nothing says was a folder."""
        if not contents or kind == "file":
            return None
        key = key_of(contents)
        found = [r for r in index.lookup_all(contents, case_insensitive=session.case_insensitive) if r["kind"] == "dir"]
        row = min(found, key=lambda r: r["deleted"], default=None)
        live = row is not None and not row["deleted"]
        if row is None and "(a folder)" not in (kind or "") and key not in bin_folders:
            return None
        if live:
            held = index.db.execute("SELECT COUNT(*) FROM entries WHERE parent_path = ? AND deleted = 0",
                                    (row["path"],)).fetchone()[0]
            if held:
                return f"no: it holds {held} file(s) or folder(s) now"
        by_i = item.format.startswith("$I")
        if by_i and item.size:
            return f"no: its $I record gives {item.size} bytes, the size of everything in it"
        for label, volume in shadow_volumes() if "(a folder)" in (kind or "") else ():
            try:
                inside = list(volume.fs.mft.get(contents.lstrip("/")).listdir())
            except Exception:
                continue
            if inside:
                return f"no: it holds files or folders in shadow copy {label}"
        why = [f"its $I record gives {item.size} bytes, so it was empty or held only empty files and folders" if by_i
               else f"its INFO2 record gives {item.size} bytes, and whether that counts a folder's files is not known here"]
        if session.volume.fs_type == "ntfs":
            seen = folder_in_journal(key) if key else None
            if seen is not None:
                empty, basis = seen.said(live)
                if empty is not None and not journal_lost[0]:
                    return f"{'yes' if empty else 'no'}: {basis}"
                why.append(basis + (", but not all of the change journal was read when the image was made" if journal_lost[0] else ""))
            else:
                why.append("the change journal could not be read" if journal_failed[0] else
                           f"its files were not followed in the change journal, being past the first "
                           f"{binfolders.MAX_FOLDERS} recycled folders" if key in unfollowed else
                           "the change journal does not have the folder in the bin")
            segment = bin_folders[key][0] if key in bin_folders else row["ref"] if row is not None else None
            names = in_logfile(segment, key[1]) if key and segment is not None else []
            if names:
                has = f"$LogFile has {binfolders.said_names(names)} taken out of it after it was given its name in the bin, and"
                # only what was logged after that can be an add of it
                if not any(end - 1 > names.since for _, end in log_missing):
                    return f"no: {has} not added after"
                why.append(f"{has} an add after that can be among what is missing from the log ({log_partly[0]})")
            else:
                why.append(f"$LogFile was not read: {log_unread[0]}" if log_unread[0] else
                           "$LogFile shows nothing taken out of it after"
                           + (f", though not all of the log can be read ({log_partly[0]})" if log_partly[0] else ""))
        names, more = once_held(row) if row is not None else ([], False)
        if names:
            why.append(f"it held {binfolders.said_names(names)} at some time (deleted files' records that name it as their "
                       f"folder, or its index's slack), before or after it was deleted")
        if more:
            why.append("not all of the names in its index's slack, or of deleted files' records, were looked at")
        return "cannot be told: " + "; ".join(why)

    def names_outside(contents, original: str | None = None) -> tuple[list | None, str | None]:
        """(other_names, a note) for contents the journal saw under another name outside the bin while it lay there;
        (None, None) for others. Read in journal_removals' pass, so only where that pass ran."""
        if not contents or removals is None:
            return None, None
        folder, name = contents.rsplit("/", 1)
        here = [r for r in index.lookup_all(folder, case_insensitive=session.case_insensitive)
                if r["kind"] == "dir" and not r["deleted"] and r["ref"] is not None]
        found = other_names.get((here[0]["ref"], name.lower())) if here else None
        if not found:
            return None, None
        listed = [{"path": path, "last_seen": seen} for path, seen in found.items()]
        # a count and the newest few, all of them in other_names (the MCP server's round r1221: eight names a row
        # made a long note)
        newest = sorted(found.items(), key=lambda kv: str(kv[1] or ""), reverse=True)[:_ops.OTHER_NAMES_SAID]
        return listed, ("the change journal shows this file had " + (
                            "another name" if len(found) == 1 else f"{len(found)} other names")
                        + " outside the bin while it lay there (a hard link): "
                        + ", ".join(f"{cli._printable(p)}, last seen {s}" for p, s in newest)
                        + (f" (the newest {len(newest)}; every one in other_names)" if len(found) > len(newest) else "")
                        + "; so it was not wholly recycled, and that name's own end (renamed, removed) is in the "
                          "journal's records (journal --lifecycles)"
                        # why a Burn folder's file has such a name (the MCP server's round r1219: pictures in
                        # Burn\Burn as hard links of Desktop\temp files, not explained)
                        + ("; it was binned from a Burn folder, where Windows stages a file added to a disc from the "
                           "same volume as a hard link of it rather than a copy, so the other name is likely the file "
                           "that was added (an inference)" if original and BURN_QUEUE.search(
                               original.replace("\\", "/").split(":", 1)[-1]) else ""))

    def purged_of(item, is_info2: bool, kind: str):
        """INFO2's purged flag as recorded; for a $I record (which keeps none), whether its $R contents are gone from
        the volume (the cdexp MCP server's round 32: null while they were gone), with a note saying it is inferred."""
        if is_info2:
            return item.purged, None
        live = kind in ("file", "dir")
        return (not live, "purged inferred from the $R contents (a $I record keeps no purged flag): "
                          + ("still on the volume" if live else "not on the volume as a live file (emptied, "
                                                                 "restored, or deleted since)"))

    with_info = bool(getattr(opts, "contents_info", False))
    info_counts = {"read": 0, "from_shadow": 0, "unread": 0, "not_asked": 0}

    def contents_info(contents, original_path, kind=None) -> dict:
        """--contents-info: the contents' file type, whether the original name's extension fits it, and SHA-256,
        read from the volume, or else from the first shadow copy that has them (the MCP server's round r1110, carried
        over: the Data Leakage PC's items only in 1@vss1 were named, and typed and hashed by hand)."""
        from .. import filetype

        none = dict.fromkeys(("contents_type", "contents_type_mismatch", "contents_sha256", "contents_read_from"))
        if not with_info or not contents:
            if not with_info and kind == "file":
                info_counts["not_asked"] += 1   # said in a note: its columns are empty because not asked for
            return none
        name = (original_path or contents).replace("\\", "/").rsplit("/", 1)[-1]
        fh = size = where = None
        live = [r for r in index.lookup_all(contents, case_insensitive=session.case_insensitive) if not r["deleted"]]
        if live and live[0]["kind"] == "dir":
            return dict(none, contents_type="folder", contents_read_from="the volume")
        if live and live[0]["kind"] == "file":
            try:
                fh, _, _ = files.open_entry(session.volume, live[0])
                size, where = live[0]["size"] or 0, "the volume"
            except Exception:
                fh = None
        if fh is None:
            for label, volume in shadow_volumes():
                try:
                    record = volume.fs.mft.get(contents.lstrip("/"))
                except Exception:
                    continue
                if record.is_dir():
                    return dict(none, contents_type="folder", contents_read_from=label)
                try:
                    fh = record.open()
                    size = fh.seek(0, 2)
                    fh.seek(0)
                    where = label
                    break
                except Exception:
                    fh = None
        if fh is None:
            info_counts["unread"] += 1
            return none

        def read(offset, length):
            fh.seek(offset)
            return fh.read(length)
        try:
            typed = filetype.describe(name, read, size)
            digest = bulkhash.sha256()
            fh.seek(0)
            done = 0
            # The whole of it, whatever its size: a hash of part of a file is not the file's (looked at for the
            # adversarial review of 2026-11-12, which noted no limit). A large one says how far it is, so the job
            # shows it is at work and can be cancelled knowingly.
            while chunk := fh.read(4 << 20):
                digest.update(chunk)
                done += len(chunk)
                if size > (256 << 20) and done % (256 << 20) < len(chunk):
                    log(f"read {done} of {size} bytes of {cli._printable(name)}")
        except Exception as exc:
            problems.append(f"{where}:{cli._printable(contents)}: contents not read: {cli._printable(failed_because(exc))}")
            info_counts["unread"] += 1
            return none
        info_counts["read"] += 1
        info_counts["from_shadow"] += where != "the volume"         # counted once the read succeeded
        return {"contents_type": typed["file_type"], "contents_type_mismatch": typed["type_mismatch"],
                "contents_sha256": digest.hexdigest(), "contents_read_from": where}

    def members_of(contents, kind) -> tuple[list | None, int | None]:
        """A recycled folder's files on the volume (the folder moved into the bin as $R..., its files with it), as
        their paths within it and sizes, at most MAX_BIN_MEMBERS; and how many there are (the MCP server's round
        r1203, ask 8). None for anything but a folder on the volume."""
        if not contents or not (kind or "").startswith("dir") or "(deleted)" in kind:
            return None, None
        prefix = contents.rstrip("/") + "/"
        # the exact prefix, as the index stores the folder's path (its files' paths are built from it): LIKE would
        # fold ASCII case and match a sibling folder differing only in case on a case-sensitive file system (the
        # commit security review of e095ee8f)
        rows = session.index.db.execute(
            "SELECT path, size FROM entries WHERE kind = 'file' AND deleted = 0 AND substr(path, 1, ?) = ? "
            "ORDER BY path", (len(prefix), prefix)).fetchall()
        return ([{"path": r["path"][len(prefix):], "size": r["size"]} for r in rows[:MAX_BIN_MEMBERS]],
                len(rows))

    def kind_of(contents) -> str:
        here = present(contents) if contents else None
        if here:
            return here
        copies = in_shadows(contents) if contents else []
        if copies:
            return "not on the volume; in shadow copy " + ", ".join(copies) + " (read it with -v LABEL@vssN)"
        return "not on the volume"

    @functools.cache
    def shadow_records() -> list:
        """(path, [labels], the first copy's MFT) of Recycle Bin records in shadow copies that the volume no longer
        has (the cdexp MCP server's round 16: the Data Leakage PC's $IT12FO0 was only in 1@vss1); read later, one at
        a time."""
        have = {row["path"].lower() for row in candidates}
        found: dict = {}
        for label, volume in shadow_volumes():
            mft = volume.fs.mft
            for top in ("$Recycle.Bin", "RECYCLER", "RECYCLED"):
                try:
                    names = list(mft.get(top).listdir())
                except Exception:
                    continue
                # A folder is listed under its long name and its 8.3 one (S-1-5-~1): one each, the longer
                longest: dict = {}
                for n in names:
                    if n.startswith(("$I", "$R")) or n.upper() == "INFO2":
                        continue
                    try:
                        segment = mft.get(f"{top}/{n}").segment
                    except Exception:
                        continue
                    if len(n) > len(longest.get(segment, "")):
                        longest[segment] = n
                for folder in [""] + sorted(longest.values()):
                    where = f"{top}/{folder}".rstrip("/")
                    try:
                        inside = list(mft.get(where).listdir()) if folder else names
                    except Exception:
                        continue
                    files: dict = {}
                    for name in inside:             # and a file under its long name and its 8.3 one
                        try:
                            segment = mft.get(f"{where}/{name}").segment
                        except Exception:
                            continue
                        if len(name) > len(files.get(segment, "")):
                            files[segment] = name
                    for name in sorted(files.values()):
                        path = f"/{where}/{name}"
                        if not (recyclebin.I_NAME.match(path) or recyclebin.INFO2_NAME.match(path)):
                            continue
                        if path.lower() in have:
                            continue
                        if path.lower() in found:
                            found[path.lower()][1].append(label)
                            continue
                        if len(found) >= MAX_SHADOW_RECORDS:
                            problems.append(f"more than {MAX_SHADOW_RECORDS} record files in shadow copies: the "
                                            f"rest are not read")
                            return list(found.values())
                        found[path.lower()] = (path, [label], mft)
        return list(found.values())

    def rows():
        yield from live_rows()
        if missing or getattr(opts, "path", None):
            return                  # only what was named: the shadow copies' own records are the default's
        budget = _ops.MAX_SHADOW_RECORD_BYTES
        for path, labels, mft in shadow_records():
            is_info2 = recyclebin.INFO2_NAME.match(path) is not None
            if budget <= 0:
                problems.append(f"records in shadow copies past {_ops.MAX_SHADOW_RECORD_BYTES >> 20} MiB: not read")
                break
            try:
                data = mft.get(path.lstrip("/")).open().read(
                    min(recyclebin.MAX_INFO2 if is_info2 else recyclebin.MAX_I_FILE, budget))
                budget -= len(data)
                items = recyclebin.parse_info2(data) if is_info2 else [recyclebin.parse_i(data)]
            except Exception as exc:
                problems.append(f"{labels[0]}:{cli._printable(path)}: {cli._printable(failed_because(exc))}")
                continue
            user = path.rsplit("/", 2)[-2]
            user = None if user.lower() in ("$recycle.bin", "recycled", "recycler") else user
            shadow_files[0] += 1
            for item in items:
                contents = recyclebin.contents_name(item, path)
                note = f"the record is only in shadow copy {', '.join(labels)}, not on the volume"
                kind = kind_of(contents)
                purged, how = purged_of(item, is_info2, kind)
                when, removed_how, restored = removal_of(contents, kind)
                if removed_how and not is_info2:        # INFO2 keeps its own purged flag
                    purged, how = (not restored), None
                elsewhere, elsewhere_note = names_outside(contents, item.original_path)
                yield {"original_path": item.original_path,
                       "deleted": cli._time_full(item.deleted_ns) if item.deleted_ns is not None else None,
                       "size": item.size, "format": item.format, "user": user, "record": item.record,
                       "drive": item.drive, "purged": purged,
                       "removed": cli._time_full(when) if when is not None else None, "removed_how": removed_how,
                       "contents": contents,
                       "contents_kind": kind, **contents_info(contents, item.original_path, kind),
                       "members": None, "members_total": None,
                       "folder_was_empty": was_empty(item, contents, kind), "other_names": elsewhere,
                       "record_file": f"{labels[0]}:{path}",
                       "record_file_deleted": False,
                       "note": "; ".join(filter(None, [note, item.note, how, elsewhere_note]))}

    def live_rows():
        for row in sorted(candidates, key=lambda r: (r["path"], r["deleted"])):
            in_bin = bool(recyclebin.INFO2_NAME.match(row["path"]) or recyclebin.I_NAME.match(row["path"]))
            try:
                data = read(row, recyclebin.MAX_I_FILE if row["name"].upper().startswith("$I") else recyclebin.MAX_INFO2)
                items, is_info2 = recyclebin.parse_record(row["name"], data)
            except Exception as exc:
                problems.append(f"{cli._printable(row['path'])}: {cli._printable(failed_because(exc))}")
                continue
            folder = row["path"].rsplit("/", 1)[0]
            user = folder.rsplit("/", 1)[-1]
            user = None if not in_bin or user.lower() in ("$recycle.bin", "recycled", "recycler") else user
            loose = None if in_bin else ("the record file is not in a Recycle Bin folder (copied out of one, or "
                                         "carved and saved): user is unknown, and contents is where its item would "
                                         "be beside it")
            if in_bin and user is None and not loose:
                # In the Recycle Bin folder itself, no SID folder: as Windows keeps one on a FAT or exFAT removable
                # drive. Who deleted it is not on this volume (the MCP server's round r1218: user null with only
                # "none on removable drives" to say why, and nowhere to look)
                loose = ("no SID folder (Windows makes none on a removable drive, and XP none on FAT): which account "
                         "deleted it "
                         "is not recorded on this volume. It is on the computer that did: original_path's drive "
                         "letter was the drive's there, and that account's shortcuts, jump lists and shell bags may "
                         "name the path")
            for item in items:
                contents = recyclebin.contents_name(item, row["path"])
                kind = kind_of(contents)
                purged, how = purged_of(item, is_info2, kind)
                when, removed_how, restored = removal_of(contents, kind)
                if removed_how and not is_info2:
                    purged, how = (not restored), None
                elsewhere, elsewhere_note = names_outside(contents, item.original_path)
                yield {"original_path": item.original_path,
                       "deleted": cli._time_full(item.deleted_ns) if item.deleted_ns is not None else None,
                       "size": item.size, "format": item.format, "user": user, "record": item.record,
                       "drive": item.drive, "purged": purged,
                       "removed": cli._time_full(when) if when is not None else None, "removed_how": removed_how,
                       "contents": contents,
                       "contents_kind": kind, **contents_info(contents, item.original_path, kind),
                       **dict(zip(("members", "members_total"), members_of(contents, kind))),
                       "folder_was_empty": was_empty(item, contents, kind), "other_names": elsewhere,
                       "record_file": row["path"], "record_file_deleted": bool(row["deleted"]),
                       "note": "; ".join(filter(None, [loose, item.note, how, elsewhere_note])) or None}

    def all_rows():
        yield from rows()
        result.summary.update(record_files=len(candidates), unreadable=len(problems))
        if log_damage:
            result.summary["log_damage"] = log_damage[0]
        result.notes.append(f"{len(candidates)} Recycle Bin record file(s) (INFO2, $I); deleted times are UTC; "
                            f"user is the folder's SID (none on removable drives, where Windows makes no SID folder: each such row's "
                            f"note says where the account may be found instead); an item not on the volume is "
                            f"looked for in its shadow copies, which contents_kind names (read one as -v LABEL@vssN), "
                            f"and records only in a shadow copy are listed too, record_file naming it; "
                            f"a folder's size is that of everything in it; removed is when an item whose contents "
                            f"are gone left the bin, from the change journal while it still holds the record "
                            f"(NTFS): removed_how says whether it was purged (its contents' FILE_DELETE) or renamed "
                            f"out (restored, or moved), and where to; empty when the journal no longer holds it")
        if not with_info and info_counts["not_asked"]:
            # the columns were empty with no word why, and readers took the contents for unreadable (the MCP server's
            # round r1216)
            result.notes.append(f"{info_counts['not_asked']} item(s) have their contents on the volume (contents_kind "
                                f"file); contents_type and contents_sha256 are empty because they are only worked "
                                f"out when asked: --contents-info types and hashes them")
        if with_info:
            result.summary["contents_read"] = info_counts["read"]
            result.notes.append(f"--contents-info: {info_counts['read']} item(s)' contents typed and hashed "
                                f"({info_counts['from_shadow']} from a shadow copy, contents_read_from naming it), "
                                f"{info_counts['unread']} not found or not readable; a folder's contents_type is "
                                f"\"folder\", not hashed; contents_type_mismatch says when the original name's "
                                f"extension does not fit what the contents are")
        result.notes.extend(f"not read: {p}" for p in problems)
        result.notes.extend(_ops.not_read_paths(session, missing))
        result.notes.extend(journal_notes)

    def as_csv(rows, _summary):
        yield _csv_line(RECYCLE_COLUMNS)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in RECYCLE_COLUMNS])

    result = Result("recycle-bin", [(c, c.replace("_", " ")) for c in RECYCLE_COLUMNS], [], {})
    result.rows = all_rows()
    result.renderers = {"csv": as_csv, "json": _jsonl}
    return norows.explained(session, result, lambda: [
        Looked("Recycle Bin record files (INFO2, $I), live, deleted and in shadow copies", len(candidates) + shadow_files[0],
               [*problems, *journal_notes], missing=missing, places=getattr(opts, "path", None) or None)])


def run_burns(session, opts, log) -> Result:
    """Disc burns that left staging files: the DAT#####.tmp, FIL#####.tmp and POST#####.tmp files (one number for a
    FIL/POST pair) a burn writes and deletes, from the change journal, grouped into burns by time, with the cdrom
    driver's events (133, and 113) from System.evtx at the same time (the cdexp MCP server's round 17). The burn type
    is not inferred from them: on the CFReDS Data Leakage PC they are the four burns NIST's key calls mastered ("with
    a CD/DVD player"), but whether a Live File System ("like a USB flash drive") write leaves such files has not been
    tested, so it is said neither way."""
    import datetime as _dt
    import types as _types

    from ..gui.analysis import KINDS

    def seconds(text):
        if not text:
            return None
        try:
            return _dt.datetime.fromisoformat(text[:19]).replace(tzinfo=_dt.timezone.utc).timestamp()
        except ValueError:
            return None

    result = Result("burns", [(c, c.replace("_", " ")) for c in BURN_COLUMNS], [], {})
    notes, staged = [], {}
    journal_read, evtx_said = False, []         # what each source gave, for a result with no row
    log("reading the change journal for burn staging files")
    try:
        journal_opts = _types.SimpleNamespace(**{**KINDS["journal"][1], "name": ["DAT?????.tmp", "FIL?????.tmp",
                                                                                 "POST?????.tmp"]})
        for row in _ops.run_journal(session, journal_opts, lambda m: None).rows:
            if not BURN_STAGING.match(row["name"] or ""):
                continue
            when = seconds(row["time"])
            got = staged.setdefault((row["file"], row["name"]), {"name": row["name"], "path": row["path"],
                                                                 "first": when, "last": when, "deleted": False})
            if when is not None:
                got["first"] = min(t for t in (got["first"], when) if t is not None)
                got["last"] = max(t for t in (got["last"], when) if t is not None)
            got["deleted"] |= "FILE_DELETE" in row["reasons"]
        journal_read = True
    except SystemExit as exc:
        notes.append(f"no change journal read ({exc}): staging files not looked for")
    lost = _ops.change_journal_lost(session) if journal_read else []
    notes += [f"{said}: a burn's files can be among what was not read" for said in lost]
    burns = []
    for item in sorted(staged.values(), key=lambda i: i["first"] or 0):
        if burns and item["first"] is not None and burns[-1]["ended"] is not None and \
                item["first"] <= burns[-1]["ended"] + BURN_GAP_SECONDS:
            burns[-1]["files"].append(item)
            burns[-1]["ended"] = max(burns[-1]["ended"], item["last"] or item["first"])
        else:
            burns.append({"started": item["first"], "ended": item["last"] or item["first"], "files": [item],
                          "events": []})
    log("reading the change journal for files deleted from the Burn folders")
    queued = []                     # (time, name, folder) of files deleted from a Burn folder during a burn
    dropped = 0

    def in_a_burn(when) -> bool:
        return when is not None and any(b["started"] is not None and b["started"] - BURN_GAP_SECONDS <= when
                                        <= (b["ended"] or b["started"]) + BURN_GAP_SECONDS for b in burns)
    # When each file in a Burn folder was created there, and which were moved from it to the Recycle Bin (a rename
    # into $Recycle.Bin): a name burned after a copy of it was binned is a second copy, staged again (the MCP server's
    # round r1218: burn 4's 20:43:20 against the Recycle Bin's 19:51:47 for the same names, left unexplained)
    created: dict = {}              # file -> time of its FILE_CREATE in a Burn folder
    leaving: dict = {}              # file -> (time, name in the Burn folder) of its last rename away from a name there
    binned: list = []               # (time, name in the Burn folder, file) moved to the Recycle Bin
    # each item at a Burn folder's top: its name there (renames followed), when it came, and when and how it left,
    # for what the folder held as each burn began: staged items a user recycled after the burn are never "deleted
    # during it" (the MCP server's round r1220: burn 1's five folders, recycled at 19:51:47, two minutes after it)
    tops: dict = {}                 # file -> its stays there: [{"name", "came", "left", "how", "folder"}], oldest first
    stays_dropped = [0]
    stays_kept = [0]                # a running count: a sum over every stay on each arrival was quadratic
    last_start = max((b["started"] for b in burns if b["started"] is not None), default=None)
    try:
        journal_opts = _types.SimpleNamespace(**KINDS["journal"][1])
        for row in _ops.run_journal(session, journal_opts, lambda m: None).rows if burns else ():
            path, reasons = row.get("path") or "", row.get("reasons") or []
            found = BURN_QUEUE.search(path)
            if row.get("time") and row.get("file"):     # one with neither says nothing of when or which
                if found and "FILE_CREATE" in reasons and row["file"] not in created:
                    created[row["file"]] = row["time"]
                top = found and "/" not in found.group(1)
                stays = tops.get(row["file"])
                held = stays[-1] if stays else None
                # made there, or moved in (a rename whose new name is there: how Explorer stages a file it moves); a
                # file that left and came back opens a new stay (the commit security review: tracking stopped at its
                # first leaving). Only an arrival before the last burn began can be in a burn's folder
                arrived = top and ("FILE_CREATE" in reasons or "RENAME_NEW_NAME" in reasons) and \
                    (held is None or held["left"] is not None)
                when_came = seconds(row["time"])
                if arrived and last_start is not None and when_came is not None and when_came <= last_start:
                    if stays_kept[0] >= _ops.MAX_BURN_QUEUED:
                        stays_dropped[0] += 1           # counted and said, never dropped in silence
                    else:
                        stays_kept[0] += 1
                        tops.setdefault(row["file"], []).append(
                            {"name": found.group(1), "came": row["time"], "left": None, "how": None,
                             "folder": bool(row.get("_directory"))})
                elif held is not None and held["left"] is None:
                    if top and "RENAME_NEW_NAME" in reasons:
                        held["name"] = found.group(1)           # renamed within the folder (design -> de)
                    elif "RENAME_NEW_NAME" in reasons and not found:
                        held["left"], held["how"] = row["time"], (
                            "recycled" if "/$recycle.bin/" in path.lower() else "moved out")
                    elif found and "FILE_DELETE" in reasons:
                        held["left"], held["how"] = row["time"], "deleted"
                if found and "RENAME_OLD_NAME" in reasons:
                    leaving[row["file"]] = (row["time"], found.group(1))
                elif "RENAME_NEW_NAME" in reasons and "/$recycle.bin/" in path.lower() and row["file"] in leaving:
                    when_left, name_left = leaving.pop(row["file"])
                    binned.append((when_left, name_left, row["file"]))
            if not found or "FILE_DELETE" not in reasons:
                continue
            when = seconds(row["time"])
            if not in_a_burn(when):     # only deletions near a burn are kept, so others cannot crowd them out
                continue
            if len(queued) >= _ops.MAX_BURN_QUEUED:
                dropped += 1            # counted and said, never dropped in silence
                continue
            queued.append((when, found.group(1), row["path"][:found.start(1) - 1],
                           {"name": found.group(1), "deleted": row["time"], "file": row["file"],
                            "folder": bool(row.get("_directory"))}))
    except SystemExit:
        pass                        # said once, by the staging files' pass
    for _when, name, _folder, detail in queued:
        detail["staged"] = created.get(detail["file"])
        before = [b for b in binned if b[1] == name and b[2] != detail["file"]
                  and (detail["staged"] is None or b[0] <= detail["staged"])]
        if before:
            when_binned, _, file_binned = max(before)
            detail["earlier_copy_binned"] = {"at": when_binned, "file": file_binned}
    if dropped:
        notes.append(f"{dropped} more deletion(s) from the Burn folders during burns past the first "
                     f"{_ops.MAX_BURN_QUEUED}: not in queued_files")
    log("reading System.evtx for the cdrom driver's events")
    events = []
    try:
        evtx_opts = _types.SimpleNamespace(**{**KINDS["evtx"][1], "path": ["/Windows/System32/winevt/Logs/System.evtx"],
                                              "ids": ["133", "113"], "providers": ["cdrom"]})
        logged = _ops.run_evtx(session, evtx_opts, lambda m: None)
        events = list(logged.rows)
        evtx_said = norows.of_result("System.evtx's cdrom events", logged)
    except SystemExit as exc:
        notes.append(f"System.evtx not read ({exc}): no drive events")
    loose = []
    for event in events:
        when = seconds(event["time_created"])
        home = next((b for b in burns if when is not None and b["started"] is not None
                     and b["started"] - BURN_GAP_SECONDS <= when <= b["ended"] + BURN_GAP_SECONDS), None)
        (home["events"] if home else loose).append(event)

    def stamp(value):
        return bounded.utc_text(value) if value else None

    def at_start(b) -> str | None:
        """What the Burn folder held as the burn began (at its top: a folder counts once), each with when and how it
        left: deleted (as Windows clears what it wrote), recycled or moved out by someone, or still there."""
        if b["started"] is None:
            return None
        held = []
        for item in (stay for stays in tops.values() for stay in stays):
            came, left = seconds(item["came"]), seconds(item["left"])
            if came is None or came > b["started"] or (left is not None and left < b["started"]):
                continue
            gone = f"{item['how']} {item['left'][:19]}Z" if item["left"] else "still there, or gone with no record"
            held.append((item["came"], f"{item['name']}{'/' if item['folder'] else ''} ({gone})"))
        held.sort()
        shown = [text for _, text in held[:MAX_BURN_AT_START]]
        return (" | ".join(shown) + (f" | and {len(held) - MAX_BURN_AT_START} more" if len(held) > MAX_BURN_AT_START
                                    else "")) if shown else None

    def rows():
        for n, b in enumerate(burns, 1):
            names = [f["name"] for f in b["files"]]
            numbers = sorted({m.group(2) for f in b["files"] if (m := BURN_STAGING.match(f["name"]))
                              and m.group(1).upper() in ("FIL", "POST")})
            folders = sorted({f["path"].rsplit("/", 1)[0] for f in b["files"]})
            mastered = any(n_.upper().startswith("FIL") for n_ in names) and \
                any(n_.upper().startswith("POST") for n_ in names)
            note = [] if mastered else ["no FIL/POST pair among its staging files"]
            if b["files"] and all(f["deleted"] for f in b["files"]):
                note.append("every staging file deleted by its end")
            # files deleted from a Burn folder while the burn ran (or within the gap of it): what Windows removes
            # once written, so likely what this burn wrote (the MCP server's round r1203: the staged files named)
            near = [(name, detail) for when, name, folder, detail in queued if when is not None and b["started"] is not None
                    and b["started"] - BURN_GAP_SECONDS <= when <= (b["ended"] or b["started"]) + BURN_GAP_SECONDS]
            yield {"session": n, "started": stamp(b["started"]), "ended": stamp(b["ended"]),
                   "staging_files": " ".join(names), "folder": " | ".join(folders),
                   "burn_numbers": " ".join(numbers) or None,
                   "queued_files": " | ".join(name for name, _ in near) or None,
                   # each one's deletion record: its time and file (MFT segment and sequence), and whether it was a
                   # folder, so a name used again tells which file it was (the MCP server's round r1204, ask 2: burn 4's
                   # folders read as ones recycled 50 minutes earlier, which were other files of the same names)
                   "queued_detail": json.dumps([detail for _, detail in near], ensure_ascii=False) if near else None,
                   "in_folder_at_start": at_start(b),
                   "drive_events": " | ".join(f"{e['time_created']} event {e['event_id']} (record {e['record']})"
                                              for e in b["events"]) or None,
                   "note": "; ".join(note) or None}
        for e in loose:
            yield {"session": None, "started": e["time_created"], "ended": None, "staging_files": None,
                   "folder": None, "burn_numbers": None, "queued_files": None, "queued_detail": None,
                   "in_folder_at_start": None,
                   "drive_events": f"{e['time_created']} event {e['event_id']} (record {e['record']})",
                   "note": "a cdrom event with no staging files near it: a burn the journal no longer holds, or "
                           "another program's exclusive use of the drive"}
        result.summary.update(burns=len(burns), drive_events=len(events), events_without_staging=len(loose),
                              staging_files=len(staged), **({"queued_dropped": dropped} if dropped else {}),
                              **({"in_folder_dropped": stays_dropped[0]} if stays_dropped[0] else {}))
        if stays_dropped[0]:
            result.notes.append(f"{stays_dropped[0]} arrival(s) in a Burn folder past the first {_ops.MAX_BURN_QUEUED} not "
                                f"followed: in_folder_at_start can miss them (summary.in_folder_dropped)")
        result.notes.append(f"{len(burns)} likely burn(s): {len(staged)} staging file(s) in the change journal, "
                            f"grouped by their names and times (an inference, not a record of a burn); "
                            f"{len(events)} cdrom event(s) (133, 113) in System.evtx, {len(loose)} with no staging "
                            f"files near them. Event 133 is the drive taken for exclusive use; evtx's decoded column "
                            f"names the caller that asked (\"Windows\" suggests Windows' own burning: an inference). "
                            f"Times are UTC. The burn type is not inferred: these are burns that left staging files; "
                            f"whether a Live File System ('like a USB flash drive') write leaves them is not tested, "
                            f"and udf-history reads such a disc itself. queued_files: files deleted from a "
                            f"user's Burn folder ('Files Ready to Be Written to the Disc') during the burn or within "
                            f"{BURN_GAP_SECONDS} s of it, which Windows removes once written: likely what it "
                            f"wrote, an inference by time. queued_detail gives each one's file (MFT record), when "
                            f"that file was created in the Burn folder (staged, when the journal still holds it), "
                            f"and earlier_copy_binned when another file of the same name had been moved from the "
                            f"Burn folder to the Recycle Bin before it was staged: a second copy, staged again, so "
                            f"the Recycle Bin's time for that name is the first copy's")
        result.notes.extend(notes)

    result.rows = rows()
    result.renderers = {"csv": lambda rows, _s: (_csv_line(r) for r in [BURN_COLUMNS] + [
        [x[c] if x[c] is not None else "" for c in BURN_COLUMNS] for x in rows]), "json": _jsonl}
    # the journal holds the last weeks or months only: read whole, it can say nothing of a burn before them
    said = [("not found", "the change journal: no burn's staging file (DAT, FIL or POST and five digits, .tmp) in the "
                          "time it still covers") if journal_read and not lost else ("not read", notes[0])]
    return norows.explained(session, result, list, said + evtx_said)


def _udf_removal(item) -> dict:
    """When an entry left the tree: `last_named` is the modified time of its parent's latest version that still named
    it, `removed` that of the next version, the first that does not (both with the version's offset). Writing that
    version is the removal, so `removed` is when it was recorded; `last_named` is the bound before it. Both null when
    the parent's versions do not show it. An entry its folder's last version still names went with the folder where that
    one's own removal is found (gone_with): said so, as the inference it is (the MCP server's round r1224)."""
    def when(version, missing):
        mtime = version.times.get("mtime")      # _time_full gives "-" for none: said in words instead
        return missing if mtime is None else cli._time_full(mtime)

    def said(version):
        if version is None:
            return None
        return f"{when(version, 'not recorded')} (@{version.offset})"
    removed = said(item.removed_by)
    gone_with = getattr(item, "gone_with", None)
    if gone_with is not None:
        removed = f"with its folder {cli._printable(gone_with[0])}: {said(gone_with[1])}"
    elif item.last_named is not None and item.removed_by is None:
        removed = "not in a later version of its folder found: with its folder, or the scan found no later one"
    # the same in plain words, with the name the folder last gave it (the MCP server's round r1220: two timestamps and
    # offsets, read only with the column notes)
    removal = None
    if item.last_named is not None:
        uid = item.unique_id & 0xFFFFFFFF
        name = next((n for n, child, deleted, _ in item.last_named.names if child == uid and not deleted), None)
        shown = f"as {cli._printable(name)!r}" if name else "under a name not read"
        before = when(item.last_named, "a time not recorded")
        if item.removed_by is not None:
            after = when(item.removed_by, "a time not recorded")
            removal = (f"removed from its folder when the folder was written at {after}; the version before, "
                       f"written at {before}, still listed it {shown}")
        elif gone_with is not None:
            removal = (f"went with its folder {cli._printable(gone_with[0])}, removed when the folder above that was "
                       f"written at {when(gone_with[1], 'a time not recorded')} (inferred: the last version found of "
                       f"the entry's own folder, written at {before}, still listed it {shown})")
        else:
            removal = (f"last listed {shown} by its folder's version written at {before}; no later version of the "
                       f"folder was found")
    return {"last_named": said(item.last_named), "removed": removed, "removal": removal}


def _udf_renames(item) -> dict:
    """When an entry got another name in its folder, from the folder's versions as `removed` is: `last_named` gave only when
    the old name was last seen (the MCP server's evaluation of stable-20261224d)."""
    said, fields = [], []
    for old, new, before, after in item.renames[:MAX_UDF_VERSIONS_SAID]:
        first, second = before.times.get("mtime"), after.times.get("mtime")
        doubt = first is not None and second is not None and second < first
        earlier = "a time not recorded" if first is None else cli._time_full(first)
        when = "a time not recorded" if second is None else cli._time_full(second)
        said.append(f"{', '.join(repr(cli._printable(n)) for n in old)} became {', '.join(repr(cli._printable(n)) for n in new)} "
                    f"when the folder was written at {when} (@{after.offset}); the version before, written at {earlier} "
                    f"(@{before.offset}), had the old name"
                    + ("; their times are the other way round, so which name came first is not certain" if doubt else ""))
        fields.append({"from": old, "to": new, "written": None if second is None else when, "offset": after.offset,
                       "before_written": None if first is None else earlier, "before_offset": before.offset,
                       "order_uncertain": doubt})
    more = len(item.renames) - MAX_UDF_VERSIONS_SAID
    return {"renamed": (" | ".join(said) + (f" | and {more} more" if more > 0 else "")) or None,
            "renamed_json": json.dumps(fields, ensure_ascii=False) if fields else None}


def _udf_version_times(item) -> str | None:
    """Every File Entry found for an entry, in the order scanned: its byte offset, its size (a file's) and its
    modified time, the one the row describes marked (the MCP server's eval round r1205: the row gave one version's
    times, and `versions` only a count)."""
    if len(item.all_versions) < 2:
        return None
    said = []
    for v in item.all_versions[:MAX_UDF_VERSIONS_SAID]:
        text = f"@{v.offset}: " + ("" if v.is_dir else f"{v.size} bytes, ") + \
            f"modified {cli._time_full(v.times.get('mtime')) or 'not recorded'}"
        said.append(text + (" (this row)" if v is item.version else ""))
    more = len(item.all_versions) - MAX_UDF_VERSIONS_SAID
    return " | ".join(said) + (f" | and {more} more" if more > 0 else "")


def run_udf_history(session, opts, log) -> Result:
    """UDF: files and folders earlier directory versions name that the current tree no longer reaches
    (cdexp/udfhistory.py). Reads every block of the volume. --extract writes the files whose data is recorded."""
    from .. import udfhistory
    from ..udf import UdfFS

    if session.volume.fs_type != "udf" or not isinstance(session.volume.fs, UdfFS):
        raise SystemExit("udf-history works on UDF volumes only")
    fs = session.volume.fs
    found = udfhistory.history(fs, log)
    extract = Path(opts.extract) if getattr(opts, "extract", None) else None
    written, taken, manifest = [], set(), None
    if extract is not None:
        private.make_dirs(extract)
        n = 1
        while True:   # chosen before any file is written: a found file named so never overwrites it, nor it one
            manifest = extract.resolve() / ("cdexp-recovered.csv" if n == 1 else f"cdexp-recovered-{n}.csv")
            if not manifest.exists() and not manifest.is_symlink():
                break
            n += 1
        taken.add(manifest)
    result = Result("udf-history", [(c, c.replace("_", " ")) for c in UDF_HISTORY_COLUMNS], [], {})

    from .. import filetype

    hashing = not getattr(opts, "no_hash", False)

    # A deleted folder's row says what of it was found, the rows under its path (round 20: a pointer per folder)
    under: dict = {}
    for item in found:
        parts = item.path.rstrip("/").split("/")
        for i in range(1, len(parts)):
            counts = under.setdefault("/".join(parts[:i]) or "/", [0, 0, 0])
            counts[0 if item.version.is_dir else 1] += 1
            counts[2] += not item.version.is_dir and item.contents.startswith("recorded")

    def inside(item):
        if not item.version.is_dir:
            return None
        folders, files, recorded = under.get(item.path.rstrip("/") or "/", (0, 0, 0))
        if not folders and not files:
            return "nothing under it found"
        return (f"{files} file(s) ({recorded} with data recorded) and {folders} folder(s) under it: the rows whose "
                f"path starts with {item.path.rstrip('/')}/")

    unread_rows = [0]       # rows whose runs hold sectors the image's acquisition could not read
    cut = [0]               # files with fewer bytes than their recorded size

    def rows():
        to_read = None
        if hashing or extract is not None:      # what is read below: the files whose data the disc still records
            to_read = sum(item.version.size for item in found
                          if not item.version.is_dir and item.contents.startswith("recorded"))
        tick = _reading_progress(log, len(found), "file entries found", to_read)
        tick(0, force=True)
        for done, item in enumerate(found, 1):
            tick(done)
            version = item.version
            digest = target = zeros = None
            short = ""
            kind = {"file_type": None, "type_mismatch": None}
            readable = not version.is_dir and item.contents.startswith("recorded")
            if readable:
                if version.embedded is not None:
                    data = version.embedded[:version.size]
                    kind = filetype.describe(item.path, lambda o, n: data[o:o + n], version.size)
                    held = len(data)
                else:
                    read, _ = filetype.runs_reader(fs.fh, version.runs, version.size)
                    kind = filetype.describe(item.path, read, version.size)
                    held = filetype.runs_held(fs.fh, version.runs, version.size, holes=True)
                short = filetype.not_all_held(held, version.size)
            if readable and (hashing or extract is not None):
                sha = bulkhash.sha256()
                zeros = onlyzeros.Zeros() if any(o is not None for o, _ in version.runs) else None
                out = None
                if extract is not None:
                    from ..files import safe_destination

                    target = safe_destination(extract, {"path": item.path, "deleted": 1, "ref": item.unique_id}, taken)
                    private.make_dirs(target.parent)
                    out = private.create(target)        # private on Windows too (D-301)
                try:
                    held = 0
                    for data in onlyzeros.passing(udfhistory.chunks(fs, version), zeros):
                        sha.update(data)
                        held += len(data)
                        tick(done, len(data))
                        if out is not None:
                            out.write(data)
                finally:
                    if out is not None:
                        out.close()
                digest = sha.hexdigest()
                # what was hashed and written, never the size recorded (the Daybreak review, 2026-12-25: a file cut
                # short was given as whole, in its row and in the manifest)
                short = filetype.not_all_held(held, version.size)
                if target is not None:
                    written.append((item.path, str(target), held, digest, short))
            times = version.times
            pieces, at = [], 0      # each extent at its place in the file: an unrecorded one moves no later run
            for offset, length in version.runs:
                pieces.append((at, length, offset, None))
                at += length
            if version.embedded is not None:
                pieces = [(0, version.size, None, version.embedded)]
            _, data_map, complete = _run_columns(pieces, version.size or 0)
            if short:
                complete = False
                cut[0] += 1

            def unread_counted(runs):
                found_unread = unread_in_runs(session, [(o, n) for o, n in runs if o is not None])
                if found_unread:
                    unread_rows[0] += 1
                return found_unread
            yield {"path": item.path, "kind": "dir" if version.is_dir else "file",
                   "size": None if version.is_dir else version.size, **kind,
                   "earlier_names": " | ".join(item.names[:-1]) or None,
                   "earlier_names_json": json.dumps(item.names[:-1], ensure_ascii=False) if item.names[:-1] else None,
                   "unique_id": item.unique_id, "entry_offset": version.offset,
                   "versions": item.versions, "version_times": _udf_version_times(item),
                   **_udf_removal(item), **_udf_renames(item),
                   "contents": "; ".join(filter(None, (_with_zeros(item.contents, zeros), short))),
                   "inside": inside(item),
                   "data_runs": ";".join(f"{o}+{n}" for o, n in version.runs if o is not None) or None,
                   "data_map": data_map, "runs_complete": complete,
                   "unread_bytes": None if version.is_dir else unread_counted(version.runs),
                   "modified": cli._time_full(times.get("mtime")), "created": cli._time_full(times.get("btime")),
                   "changed": cli._time_full(times.get("ctime")), "accessed": cli._time_full(times.get("atime")),
                   "sha256": digest, "extracted": str(target) if target else None}
        files_found = sum(1 for f in found if not f.version.is_dir)
        result.summary.update(entries=len(found), files=files_found, not_whole=cut[0])
        if cut[0]:
            result.notes.append(f"{cut[0]} file(s) are not whole: their extents hold fewer bytes than the size recorded, or "
                                f"lie past the end of the volume. Their contents say how many bytes there are, "
                                f"runs_complete is false, and sha256, file_type and the file written are of those bytes only")
        result.notes.append(f"{len(found)} entries ({files_found} files, {len(found) - files_found} folders) found in "
                            f"earlier versions of the directories and no longer in the current tree. A recorded "
                            f"file's sha256 is in its row (unless hashing is off), and extract (--extract) writes "
                            f"the files with a manifest; its data_runs are volume byte OFFSET+LENGTH ranges, read with "
                            f"{rawread.how_to_read()}; they leave out unrecorded extents, so data_map gives each run "
                            f"its place in the file (FILEOFF@VOLOFF+LEN) and runs_complete whether they cover it. "
                            f"A row's file opens as @at:ENTRY_OFFSET (its File Entry, by entry_offset) in cat, stat, "
                            f"cp and the API's entry, download-ticket and download")
        if unread_in_runs(session, []) is None:
            result.notes.append("unread_bytes is empty: this image keeps no record of sectors its acquisition could "
                                "not read (or the volume is not one range of the disk), so whether a row's runs "
                                "hold such sectors is not known from it")
        else:
            result.summary["rows_with_unread_bytes"] = unread_rows[0]
            result.notes.append(f"unread_bytes is how many bytes of a row's runs lie in sectors the image says its "
                                f"acquisition could not read: zeros in the image, not the disc's bytes, so such a "
                                f"row's contents and sha256 are of the image, with those zeros in them, whatever "
                                f"runs_complete says. {unread_rows[0]} row(s) have some")
        if extract is not None:
            with io.TextIOWrapper(private.create(manifest), encoding="utf-8", newline="") as f:
                f.write("path,file,size,sha256,note\n")
                for row in written:
                    f.write(f"{_csv_line(row).rstrip()}\n")
            result.notes.append(f"{len(written)} file(s) written to {extract} (manifest: {manifest})")

    def as_csv(rows, _summary):
        yield _csv_line(UDF_HISTORY_COLUMNS)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in UDF_HISTORY_COLUMNS])

    result.rows = rows()
    result.renderers = {"csv": as_csv, "json": _jsonl}
    return result
