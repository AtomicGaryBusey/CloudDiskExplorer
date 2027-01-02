"""Integrity-check analyses, moved from ops.py with no change of behaviour (the owner's lifecycle choice of 2026-12-19: ops.py split into a module per analysis, a group at a time): check-archive, check-volume, check-times, check-image and check-disk. ops re-exports their names."""

from __future__ import annotations

from .. import bulkhash
from .. import cli
from .. import ops as _ops
from ..account import NO_ANSWER
from ..unread import failed_because, needed, unanswered
from pathlib import Path
import json
import time
from ..ops import (APFS_ADDED_SLACK_NS, ARCHIVE_COLUMNS, CHECK_BATCH, CHECK_DISK_COLUMNS, FINDING_COLUMNS, MAX_FOLDER_ARCHIVES, MAX_FOLDER_FILES, MAX_IMAGE_HASHES, PROGRESS_SECONDS, Result, _cell, _csv_line, _directories_under, _require_ntfs, place_findings, split_also)


def run_check_archive(session, opts, log) -> Result:
    """Every member read and checked against what the archive recorded (see cdexp/archive/check.py)."""
    from ..archive.check import check

    path = getattr(opts, "path", None)
    entry = None
    if path:
        here = session.index.lookup_all(path, case_insensitive=session.case_insensitive)
        entry = ([r for r in here if not r["deleted"]] or here or [None])[0]
    if entry is not None and entry["kind"] == "dir":
        return _check_archive_folder(session, entry, opts, log, check)
    if path:
        # An archive stored as a file inside the volume (a zip in a user's Downloads): opened through the index and
        # read where it lies, its members checked as an archive opened as a disk is (the cdexp MCP server's round 19)
        from .. import files
        from ..archive import ArchiveError

        found = [r for r in session.index.lookup_all(path, case_insensitive=session.case_insensitive)
                 if not r["deleted"]] or session.index.lookup_all(path, case_insensitive=session.case_insensitive)
        row = found[0] if found else None
        if row is None:
            raise SystemExit(f"not found: {cli._printable(path)}")
        if row["kind"] != "file":
            raise SystemExit(f"{cli._printable(path)} is a {row['kind']}, not an archive file")
        log(f"opening {cli._printable(path)} where it lies, as an archive")
        try:
            fs, parts, lacking = _open_beside(session, row)
        except ArchiveError as exc:
            raise SystemExit(f"{cli._printable(path)}: not an archive this reads ({exc})")
        except (files.ContentsUnavailable, OSError, ValueError) as exc:
            raise SystemExit(f"{cli._printable(path)}: not read ({exc})")
        where = f"{cli._printable(path)} in volume {session.volume.label}" + (f", a set of {len(parts)} parts" if parts else "") + ": "
    elif session.volume.fs_type != "archive":
        raise SystemExit("check-archive works on archives only (a zip, tar, 7z, cab, RAR, .gz, ... opened as a disk), "
                         "or on an archive file inside a volume named with --path")
    else:
        fs, where, lacking = session.volume.fs, "", ""
    summary = {"archive": where + fs.describe(), "counts": {}, **_archive_folders(fs)}
    show_all = bool(getattr(opts, "all", False))

    def rows():
        counts = summary["counts"]
        for row in check(fs, log=log):
            counts[row["status"]] = counts.get(row["status"], 0) + 1
            yield {"archive": path or None, **row}

    def as_text(rows, summary):
        rows = list(rows)
        counts = summary["counts"]
        yield f"{cli._printable(summary['archive'])}\n"
        yield (f"{sum(counts.values())} checked: " + ", ".join(f"{counts.get(k, 0)} {k}" for k in
               _statuses(counts)) + "\n")
        for r in rows:
            if show_all or r["status"] != "ok":
                when = f" (modified {r['modified']})" if show_all and r.get("modified") else ""
                yield f"[{r['status']}] {cli._printable(r['path'])}{when}" + (f": {cli._printable(r['detail'])}" if r["detail"] else "") + "\n"

    def as_json(rows, summary):
        yield json.dumps({"archive": summary["archive"], "members": list(rows), "counts": summary["counts"],
                          **({"folders": summary["folders"]} if "folders" in summary else {})},
                         indent=2) + "\n"

    return Result("check-archive", ARCHIVE_COLUMNS, rows(), {"txt": as_text, "json": as_json, "csv": _archive_csv},
                  summary, [f"{cli._printable(path)}: {cli._printable(lacking)}"] if lacking else [])


def _open_beside(session, row, look=None) -> tuple:
    """(the archive that begins in this file of a volume, the paths of its parts, what the set lacks or ""): with the parts
    beside it there, when it is the first of a split set, as `inner:` opens it."""
    from .. import files, inner
    from ..archive import open_archive

    fh, runs, unit = files.open_entry(session.volume, row)
    first = inner.InnerDisk(fh, row["size"] or 0, session.disk, session.volume, runs, unit,
                            f"{session.volume.label}:{row['path']}", cli._printable(row["path"]))
    disk = cli._inner_set(session, row, first, look)
    parts = getattr(disk, "cdexp_parts", [])
    return open_archive(disk if parts else fh, name_hint=row["name"]), parts, getattr(disk, "cdexp_incomplete", None) or ""


def _statuses(counts) -> tuple:
    return ("ok", "bad", "warning", "unchecked", *(["not read"] if "not read" in counts else []))


def _archive_folders(fs) -> dict:
    """{"folders": N}: the archive's members that are folders, which have no contents to check and so no row. The
    archive's own description counts every member ("zip archive, 9 members"), and 9 beside 6 rows read as rows
    missing (the cdexp MCP server's round r1112)."""
    try:
        with needed():
            return {"folders": sum(1 for member in fs.members() if member.kind == "dir")}
    except Exception as exc:
        if unanswered(exc) is not None:
            raise
        return {}


def _check_archive_folder(session, folder, opts, log, check) -> Result:
    """check-archive on a folder: every file under it that opens as an archive (tried by its first bytes, up to
    MAX_FOLDER_FILES files and MAX_FOLDER_ARCHIVES archives), each member checked, its row naming its archive (the cdexp
    MCP server's eval runs of 2026-11-04)."""
    from .. import files, inner
    from ..archive import ArchiveError

    show_all = bool(getattr(opts, "all", False))
    summary = {"archive": f"folder {cli._printable(folder['path'])} in volume {session.volume.label}", "counts": {},
               "archives": []}
    notes: list = []

    def rows():
        counts, tried, look, joined = summary["counts"], 0, inner.Folder(session), set()
        for row in session.index.walk(folder["path"]):
            if row["kind"] != "file" or row["deleted"] or not row["size"] or row["path"] in joined:
                continue
            if tried >= MAX_FOLDER_FILES or len(summary["archives"]) >= MAX_FOLDER_ARCHIVES:
                notes.append(f"more than {MAX_FOLDER_FILES} files or {MAX_FOLDER_ARCHIVES} archives under the "
                             f"folder: the rest are not checked (name a folder further down)")
                break
            tried += 1
            if tried % 200 == 0:
                log(f"checked {tried} of up to {MAX_FOLDER_FILES} files for archives")
            try:
                fs, parts, lacking = _open_beside(session, row, look)
                fs.members()
            except (ArchiveError, files.ContentsUnavailable, OSError, ValueError) as exc:
                if unanswered(exc) is not None:           # not known to be none
                    counts["not read"] = counts.get("not read", 0) + 1
                    yield {"archive": row["path"], "path": "", "status": "not read", "detail": NO_ANSWER}
                continue                                  # not an archive this reads (most files): passed over
            except SystemExit as exc:                     # a part of the set that is here cannot be opened
                counts["not read"] = counts.get("not read", 0) + 1
                yield {"archive": row["path"], "path": "", "status": "not read", "detail": failed_because(exc)}
                continue
            joined.update(parts)
            if lacking:
                notes.append(f"{cli._printable(row['path'])}: {cli._printable(lacking)}")
            own: dict = {}
            for found in check(fs, log=log):
                counts[found["status"]] = counts.get(found["status"], 0) + 1
                own[found["status"]] = own.get(found["status"], 0) + 1
                yield {"archive": row["path"], **found}
            summary["archives"].append({"path": row["path"], "archive": fs.describe(), "counts": own, **({"parts": parts} if parts else {}),
                                        **_archive_folders(fs)})
        summary["files_tried"] = tried

    def as_text(rows, summary):
        rows = list(rows)
        counts = summary["counts"]
        yield f"{cli._printable(summary['archive'])}: {len(summary['archives'])} archive(s)\n"
        yield (f"{sum(counts.values())} checked: " + ", ".join(f"{counts.get(k, 0)} {k}" for k in
               _statuses(counts)) + "\n")
        for r in rows:
            if show_all or r["status"] != "ok":
                yield (f"[{r['status']}] {cli._printable(r['archive'])} :: {cli._printable(r['path'])}"
                       + (f": {cli._printable(r['detail'])}" if r["detail"] else "") + "\n")

    def as_json(rows, summary):
        yield json.dumps({"archive": summary["archive"], "members": list(rows), "counts": summary["counts"],
                          "archives": summary["archives"]}, indent=2) + "\n"

    result = Result("check-archive", ARCHIVE_COLUMNS, rows(), {"txt": as_text, "json": as_json, "csv": _archive_csv},
                    summary, notes)
    return result


def _archive_csv(rows, _summary):
    yield _csv_line([k for k, _ in ARCHIVE_COLUMNS])
    for r in rows:
        yield _csv_line([r.get(k) if r.get(k) is not None else "" for k, _ in ARCHIVE_COLUMNS])


def _check_refs_volume(session, opts, log) -> Result:
    from ..refs import RefsVolume
    from ..refs.check import run

    if isinstance(session.volume.fs, RefsVolume):
        raise SystemExit(f"check-volume: {session.volume.fs.describe()}")
    coverage, findings = run(session.volume.fs, integrity=bool(getattr(opts, "integrity", False)), log=log)
    summary = {"volume": session.volume.label, "coverage": coverage, "extracted": []}

    def as_text(rows, summary):
        rows = list(rows)
        for name, value in summary["coverage"].items():
            yield f"{name}: {value}\n"
        yield f"{len(rows)} finding(s)" + (":" if rows else "") + "\n"
        for f in rows:
            yield f"[{f['check']}] {f['severity']}: {cli._printable(f['detail'])}\n"

    def as_json(rows, summary):
        yield json.dumps({"volume": summary["volume"], "coverage": summary["coverage"], "findings": list(rows),
                          "extracted": []}, indent=2) + "\n"

    return Result("check-volume", FINDING_COLUMNS, findings, {"txt": as_text, "json": as_json}, summary)


def _check_fat_volume(session, opts, log) -> Result:
    """check-volume on FAT12, FAT16 and FAT32 (fatcheck.py): the FAT copies, the boot sector's backup, FSInfo, the dirty
    flags, each live file's cluster chain, and lost chains; on exFAT (exfatcheck.py): the boot region's checksums and
    backup, VolumeFlags, PercentInUse, every live entry set (SetChecksum, NameHash), each file's clusters against the
    FAT and the allocation bitmap, cross-links and lost clusters; on UDF (udfcheck.py): the anchors, the main and
    reserve volume descriptor sequences, every descriptor's CRC, and the logical volume integrity descriptor; on XFS (xfscheck.py): the checksum
    of every block of the volume's own structures; on Btrfs (btrfscheck.py): every copy of the superblock and of each tree block, and
    with `integrity` of each sector of data."""
    from .. import btrfscheck, exfatcheck, fatcheck, udfcheck, xfscheck
    from ..udf import UdfError

    kind = {"fat": "FAT", "exfat": "exFAT", "xfs": "XFS", "btrfs": "Btrfs"}.get(session.volume.fs_type, "UDF")
    if any(getattr(opts, k, None) for k in ("extract_bad", "extract_slack", "extract_unowned", "ram_slack")) or \
            kind != "Btrfs" and getattr(opts, "integrity", None):
        raise SystemExit(f"check-volume on {kind} takes none of the NTFS and ReFS options" + (
            " but --integrity" if kind == "Btrfs" else ""))
    try:
        if kind == "FAT":
            findings, coverage = fatcheck.check(session.volume.fh, log, getattr(session.volume, "name_encoding", None) or "cp437")
        elif kind == "exFAT":
            findings, coverage = exfatcheck.check(session.volume.fh, log)
        elif kind == "XFS":
            def name(ino):
                row = session.index.db.execute("SELECT path FROM entries WHERE ref = ? ORDER BY deleted, path LIMIT 1",
                                               (ino,)).fetchone()
                return row["path"] if row else None

            findings, coverage = xfscheck.check(session.volume, name, log)
        elif kind == "Btrfs":
            findings, coverage = btrfscheck.check(session.volume, session.disk, log, bool(getattr(opts, "integrity", None)))
        else:
            findings, coverage = udfcheck.check(session.volume.fh, session.volume.size, log)
    except (fatcheck.FatCheckError, exfatcheck.ExfatCheckError, UdfError, xfscheck.XfsCheckError,
            btrfscheck.BtrfsCheckError) as exc:
        raise SystemExit(f"check-volume: {exc}")
    for f in findings:
        f.setdefault("ref", None)
    summary = {"volume": session.volume.label, "coverage": coverage, "extracted": []}

    def as_text(rows, summary):
        rows = list(rows)
        for name, value in summary["coverage"].items():
            yield f"{name}: {value}\n"
        yield f"{len(rows)} finding(s)" + (":" if rows else "") + "\n"
        for f in rows:
            where = f" {cli._shown(f['path'], path=True)}" if f.get("path") else ""
            yield f"[{f['check']}] {f['severity']}:{where}\n    {cli._printable(f['detail'])}\n"

    def as_json(rows, summary):
        yield json.dumps({"volume": summary["volume"], "coverage": summary["coverage"], "findings": list(rows),
                          "extracted": []}, indent=2) + "\n"

    return Result("check-volume", FINDING_COLUMNS, findings, {"txt": as_text, "json": as_json}, summary)


@needed()
def run_check_volume(session, opts, log) -> Result:
    from .. import extendcheck, mftmirror, volcheck

    if session.volume.fs_type == "refs":
        return _check_refs_volume(session, opts, log)
    if session.volume.fs_type in ("fat", "exfat", "udf", "xfs", "btrfs"):
        return _check_fat_volume(session, opts, log)
    _require_ntfs(session, "check-volume")
    volume = session.volume
    paths = dict(session.index.db.execute(
        "SELECT ref, path FROM entries WHERE deleted = 0 AND ref IS NOT NULL ORDER BY path DESC"))
    mirror = mftmirror.compare(volume.fh)
    boot = volcheck.check_boot(volume, session.disk)
    bad = volcheck.bad_clusters(volume)
    findings = []
    if mftmirror.describe(mirror):
        findings.append({"check": "mftmirr", "severity": "inconsistent", "detail": mftmirror.describe(mirror)})
    if getattr(volume.fs, "cdexp_mirrored", None):
        findings.append({"check": "mftmirr", "severity": "inconsistent",
                         "detail": f"$MFT records {volume.fs.cdexp_mirrored} are broken; the volume was opened "
                                   f"through $MFTMirr's copies"})
    if boot["status"] == "differs":
        findings.append({"check": "boot", "severity": "inconsistent",
                         "detail": f"the backup boot sector ({boot['where']}, byte {boot['offset']}) differs from "
                                   f"the boot sector in: {', '.join(boot['regions'])}. One of them was changed "
                                   f"after formatting (bootkits and wipers change the boot sector)"})
    elif "said" in boot:
        findings.append({"check": "boot", "severity": "inconsistent", "detail": boot["said"]})
    elif boot["status"] == "no size":
        findings.append({"check": "boot", "severity": "inconsistent",
                         "detail": f"the boot sector gives {boot['total']} sectors of {boot['sector']} bytes: its "
                                   f"backup cannot be placed, and NTFS formats write neither as 0 (the boot sector "
                                   f"was changed after formatting, or this is not one NTFS wrote)"})
    elif boot["status"] == "not found":
        findings.append({"check": "boot", "severity": "note",
                         "detail": "no backup boot sector found in the volume's last sector or just after the "
                                   "partition"})
    if bad:
        clusters = sum(count for _, count in bad)
        findings.append({"check": "badclus", "severity": "inconsistent",
                         "detail": f"$BadClus marks {clusters} cluster(s) bad in {len(bad)} run(s) (LCN "
                                   + ", ".join(f"{lcn}+{count}" for lcn, count in bad[:10])
                                   + "). A virtual disk has no bad sectors: data may be hidden there. Export "
                                     "them with --extract-bad"})
    hidden_dirs = [(row["ref"], row["path"], json.loads(row["ntfs"])["dir_data"]) for row in session.index.db.execute(
        "SELECT ref, path, ntfs FROM entries WHERE kind = 'dir' AND ntfs LIKE '%\"dir_data\"%'")]
    for ref, path, size in hidden_dirs:
        findings.append({"check": "dirdata", "severity": "inconsistent", "path": path, "ref": ref,
                         "detail": f"the directory has an unnamed $DATA attribute ({size} bytes). NTFS never "
                                   f"creates one and Windows never shows it: data was hidden there by editing the "
                                   f"MFT. Read it with `cat '{path}::$DATA'`; exports include it as [$DATA]"})
    extend_coverage, extend_findings = extendcheck.check(volume, paths, log)
    findings += [{"check": f.check, "severity": "inconsistent", "path": f.path, "ref": f.ref, "detail": f.detail}
                 for f in extend_findings]
    from .. import allocation

    log("decoding every attribute's clusters")
    alloc = allocation.survey(volume, want_tails=bool(getattr(opts, "ram_slack", False)))
    unowned = allocation.unowned_runs(volume, alloc)
    if unowned:
        findings.append({"check": "unowned", "severity": "inconsistent",
                         "detail": f"$Bitmap marks {sum(c for _, c in unowned)} cluster(s) in use that no file owns, in "
                                   f"{len(unowned)} run(s) (LCN " + ", ".join(f"{a}+{c}" for a, c in unowned[:10])
                                   + (f"). {alloc.damaged} MFT record(s) are damaged: the files they were of may own "
                                      f"these" if alloc.damaged else
                                      "). NTFS never leaves clusters like that (0 on four Windows volumes): data may "
                                      "be hidden there") + ". Export them with --extract-unowned"})
    for segment, stream, real, allocated in alloc.over:
        extra = (allocated - (real + volume.fs.cluster_size - 1) // volume.fs.cluster_size * volume.fs.cluster_size)
        findings.append({"check": "overalloc", "severity": "note", "path": paths.get(segment, f"@{segment}")
                         + (f":{stream}" if stream else ""), "ref": segment,
                         "detail": f"{extra // volume.fs.cluster_size} whole cluster(s) allocated beyond the stream's "
                                   f"size ({real} bytes, {allocated} allocated). Applications that preallocate do this "
                                   f"(0-3 files per clean volume, all logs and databases); a disk editor can too. "
                                   f"`cat --slack` reads them"})
    if alloc.boot_allocated is not None and alloc.boot_allocated != 8192:
        findings.append({"check": "boot", "severity": "inconsistent",
                         "detail": f"$Boot has {alloc.boot_allocated} bytes allocated; Windows gives it 8192 "
                                   f"(16 sectors). Extra clusters given to $Boot can hide data: read them with "
                                   f"`cat /$Boot`"})
    expected = allocation.default_cluster_size(volume.size)
    if volume.fs.cluster_size != expected:
        findings.append({"check": "clustersize", "severity": "note",
                         "detail": f"the cluster size is {volume.fs.cluster_size} bytes; Windows' default for a "
                                   f"volume this size is {expected}. Chosen at format time: some workloads ask for "
                                   f"larger clusters, and larger clusters leave more file slack to hide data in"})
    slack_files = allocation.ram_slack(volume, session.disk, alloc, log) if getattr(opts, "ram_slack", False) else []
    for segment, size, nonzero in slack_files:
        findings.append({"check": "ramslack", "severity": "inconsistent", "path": paths.get(segment, f"@{segment}"),
                         "ref": segment,
                         "detail": f"{nonzero} non-zero byte(s) between the end of the file ({size} bytes) and the end "
                                   f"of its last sector. Windows writes zeros there, also when a file is truncated "
                                   f"(0 of 165,000 files on four Windows volumes): data hidden in the file's slack, "
                                   f"or a file last written by another NTFS driver (ntfs-3g keeps old bytes after a "
                                   f"truncation). `cat --slack` reads it"})
    slack = volcheck.slack_regions(volume)
    for r in slack:
        if r["nonzero"]:
            findings.append({"check": "slack", "severity": "inconsistent",
                             "detail": f"{r['nonzero']} non-zero bytes in the {r['kind']} ({r['length']} bytes at "
                                       f"byte {r['offset']} of the volume; first bytes {r['head']}). Windows leaves "
                                       f"it empty: data may be hidden there. Export it with --extract-slack"})
    extracted = (volcheck.extract_bad(volume, session.disk, bad, Path(opts.extract_bad))
                 if opts.extract_bad and bad else [])
    if getattr(opts, "extract_unowned", None) and unowned:
        extracted += allocation.extract_clusters(volume, unowned, opts.extract_unowned, "unowned")
    if getattr(opts, "extract_slack", None):
        extracted += volcheck.extract_slack(volume, slack, Path(opts.extract_slack))
    coverage = {"mftmirr": f"{mirror.get('records', 0)} records compared",
                "boot": boot["status"] + (f" ({boot['where']})" if "where" in boot else ""),
                "badclus": f"{sum(c for _, c in bad)} bad cluster(s)",
                "dirdata": f"{len(hidden_dirs)} directories with an unnamed $DATA attribute",
                "allocation": f"{alloc.records} records; " + (f"{alloc.damaged} damaged; " if alloc.damaged else "") +
                              ("too many reads of $MFT failed, and some of these were not looked at; " if alloc.given_up else "") +
                              f"{sum(c for _, c in unowned)} used cluster(s) no file owns; "
                              f"{len(alloc.over)} stream(s) allocated whole clusters beyond their size; $Boot "
                              f"{alloc.boot_allocated} bytes; cluster size {volume.fs.cluster_size} "
                              f"({'default' if volume.fs.cluster_size == expected else 'not the default'})",
                "ram slack": (f"{len(alloc.tails)} files checked, {len(slack_files)} with data (only files whose "
                              f"main stream is non-resident, not sparse, compressed or encrypted, and ends inside "
                              f"a sector; resident files have no slack)"
                              if getattr(opts, "ram_slack", False) else "not checked (--ram-slack)"),
                "slack": "; ".join(f"{r['kind']} {r['length']} B, {r['nonzero']} non-zero" for r in slack) or "none",
                **extend_coverage}
    summary = {"volume": volume.label, "coverage": coverage, "extracted": extracted}

    def as_text(rows, summary):
        rows = list(rows)
        for name, value in summary["coverage"].items():
            yield f"{name}: {value}\n"
        yield f"{len(rows)} finding(s)" + (":" if rows else "") + "\n"
        for f in rows:
            where = f"{cli._printable(f['path'])}  @{f['ref']}: " if "path" in f else ""
            yield f"[{f['check']}] {f['severity']}: {where}{cli._printable(f['detail'])}\n"
        for item in summary["extracted"]:
            what = (f"{item.get('kind', 'bad clusters')} LCN {item['lcn']}+{item['clusters']}" if "lcn" in item
                    else f"{item['kind']} at {item['offset']}")
            yield f"extracted {what} to {item['file']}  sha256={item['sha256']}\n"

    def as_json(rows, summary):
        yield json.dumps({"volume": summary["volume"], "coverage": summary["coverage"], "findings": list(rows),
                          "extracted": summary["extracted"]}, indent=2) + "\n"

    return Result("check-volume", FINDING_COLUMNS, findings, {"txt": as_text, "json": as_json}, summary)


@needed()
def run_check_times(session, opts, log) -> Result:
    import time

    from .. import timecheck

    if session.volume.fs_type == "apfs":
        return _check_times_apfs(session, opts)
    if session.volume.fs_type in ("fat", "exfat"):
        return _check_times_fat(session, opts)
    _require_ntfs(session, "check-times")
    root = session.entry(opts.path)["path"]
    db = session.index.db
    rows = _directories_under(db, root, "ref, path, kind", kind_dir=False)
    paths: dict[int, str] = {}
    for ref, path, _ in rows:
        paths.setdefault(ref, path)
    directories = sorted({ref for ref, _, kind in rows if kind == "dir"})
    wanted = None if root == "/" else set(paths)
    checks = opts.only or ["mftmirr", "i30", "records", "usn", "logfile"] + (["history"] if opts.history else [])
    started = time.perf_counter()
    opened = []  # disks opened for --also, closed when the check is done (the GUI server is long-lived)
    try:
        return _check_times(session, opts, log, root, db, paths, directories, wanted, checks, started, opened)
    finally:
        for disk in opened:
            disk.close()


def _check_times(session, opts, log, root, db, paths, directories, wanted, checks, started, opened) -> Result:
    import time

    from .. import timecheck

    from .. import journal as change_journal

    found = change_journal.look_for(session)
    reports = {}
    stitched = log_records = log_from = None
    lost: list[str] = []            # of the other copies' journals, what nobody read
    history_lines: list[str] = []
    copies = None
    if opts.history or opts.also:
        from .. import history

        others = []
        for also_index, spec in enumerate(opts.also or []):
            checked = getattr(opts, "also_pairs", None)      # split once where a request was checked (the GUI)
            name, label = checked[also_index] if checked else split_also(spec)
            other = cli.open_any(cli.resolve_source(name), cli.load_keys(name))
            opened.append(other)
            # The name labels the copy in the report: never a SAS token.
            shown = cli._describe(name)      # every URL in it, a composite's too
            others.append((shown, other, label or session.volume.label, cli.load_keys(name)))
        try:
            copies = history.gather(session.disk, session.volume.label, session.keys, others, log)
            if found:                       # the live volume was opened anew
                copies[0].volume.fs.cdexp_journal = session.volume.fs.cdexp_journal
        except ValueError as exc:
            raise SystemExit(str(exc))
        log(f"history: {len(copies) - 1} older cop{'y' if len(copies) == 2 else 'ies'} of volume {session.volume.label}")
        journals = history.read_journals(copies, log)
        stitched = history.stitch_journals(journals)
        log_records, log_from, log_lines = history.stitch_logs(copies, log)
        lost = [j.unread for j in journals if j.unread and not j.copy.live] + list(log_records.unread)
        history_lines = stitched.windows + log_lines
    if "mftmirr" in checks:
        from ..mftmirror import NAMES, compare, describe

        mirror = compare(session.volume.fh)
        report = timecheck.Report(coverage={"records compared": mirror.get("records", 0)})
        if describe(mirror):
            for item in mirror["differ"]:
                report.findings.append(timecheck.Finding(
                    "mftmirr", item["record"], f"/{NAMES[item['record']]}", describe({"differ": [item]})))
        if getattr(session.volume.fs, "cdexp_mirrored", None):
            report.coverage["opened through the mirror"] = session.volume.fs.cdexp_mirrored
        reports["mftmirr"] = report
    if "i30" in checks:
        log("check 1/3: $I30 index entries")
        reports["i30"] = timecheck.check_i30(session.volume, session.disk, db, directories, paths, log)
    if "records" in checks:
        reports["records"] = timecheck.check_records(db, wanted, paths)
    if "usn" in checks:
        log("check 2/3: $UsnJrnl change journal")
        if stitched is not None:
            window = (f"stitched from {len(copies)} copies, continuous since {timecheck._fmt(stitched.continuous_since)}"
                      if stitched.continuous_since else "empty")
            reports["usn"] = timecheck.check_usn(session.volume, session.disk, wanted, paths, log,
                                                 records=stitched.records, window=window, partly=stitched.partly)
        else:
            reports["usn"] = timecheck.check_usn(session.volume, session.disk, wanted, paths, log)
    if "logfile" in checks:
        log("check 3/3: $LogFile")
        # Time changes made through the API are in the change journal; the $LogFile check needs them.
        journal = reports.get("usn") or timecheck.check_usn(
            session.volume, session.disk, wanted, paths, log, records=stitched.records if stitched else None,
            partly=bool(stitched and stitched.partly))
        reports["logfile"] = timecheck.check_logfile(
            session.volume, session.disk, wanted, paths, log, api_changed=journal.api_changed,
            tunneled=journal.tunneled, records=log_records, continuous_from=log_from,
            journal_from=journal.journal_since, journal_partly=journal.journal_partly)
    if "history" in checks and copies is not None:
        log("check 4/4: older copies of the MFT")
        journal = reports.get("usn") or timecheck.check_usn(
            session.volume, session.disk, wanted, paths, log, records=stitched.records)
        reports["history"] = history.check_history(copies, wanted, paths, journal.api_changed,
                                                   stitched.continuous_since, log, partly=stitched.partly)
        for gap in stitched.gaps:
            reports["history"].findings.append(timecheck.Finding(
                "history", 0, "/$Extend/$UsnJrnl",
                f"the stitched change journals have a gap between USN {gap[0]} and {gap[1]}: records were "
                f"lost between the copies, so older ones are reported but not relied on", "note"))
        for before, after in stitched.id_changes:
            reports["history"].findings.append(timecheck.Finding(
                "history", 0, "/$Extend/$UsnJrnl",
                f"the change journal has a different ID in {after} than in {before}: it was deleted and "
                f"recreated in between (fsutil usn deletejournal is an anti-forensic step; some backup and "
                f"indexing software also does it)", "note"))
    # A file with an 8.3 name has two index entries: report each finding once.
    findings = list({(f.check, f.ref, f.detail.split(" in its directory")[0]): f
                     for report in reports.values() for f in report.findings}.values())
    summary = {"volume": session.volume.label, "path": root, "copies": history_lines,
               "coverage": {name: report.coverage for name, report in reports.items()}}
    if "logfile" in reports:
        summary["log_damage"] = reports["logfile"].log_damage

    def as_text(rows, summary):
        rows = list(rows)
        for line in summary["copies"]:
            yield f"copy {line}\n"
        for name, coverage in summary["coverage"].items():
            yield f"{name}: " + "; ".join(f"{k} {v}" for k, v in coverage.items()) + "\n"
        yield f"{len(rows)} finding(s)" + (":" if rows else "") + "\n"
        for f in sorted(rows, key=lambda f: (f["path"], f["check"])):
            yield (f"[{f['check']}] {f['severity']}: {cli._shown(f['path'], path=True)}  @{f['ref']}\n"
                   f"    {cli._printable(f['detail'])}\n")

    def as_json(rows, summary):
        yield json.dumps({"volume": summary["volume"], "path": summary["path"], "copies": summary["copies"],
                          "coverage": summary["coverage"], "findings": list(rows)}, indent=2) + "\n"

    result = Result("check-times", FINDING_COLUMNS, [vars(f) for f in findings],
                    {"txt": as_text, "json": as_json}, summary)
    if found:
        result.notes.append(found)
    if "usn" in checks or "logfile" in checks:      # (the $LogFile check reads the change journal too)
        result.notes += _ops.change_journal_lost(session)
    if "logfile" in checks:
        result.notes += _ops.journal_file_lost(session, "$LogFile", "ref", 2)
    result.notes += lost
    for report in {id(r): r for r in (*reports.values(), *([journal] if "logfile" in checks else []))}.values():
        result.notes += report.notes
    if ("usn" in reports or "logfile" in reports) and not timecheck.independent(reports):
        result.notes.append(
            "nothing independent to compare the times with: no change journal records and no $LogFile record of "
            "a file's creation (see the coverage lines). Times changed through SetFileTime then leave only their "
            "own form: `find --with truncated-times` lists the files whose created, modified and accessed times "
            "are whole seconds or milliseconds while changed is not")
    result.notes.append(f"{time.perf_counter() - started:.1f} s; {session.disk.stats}")
    return result


def _check_times_fat(session, opts) -> Result:
    """check-times on FAT and exFAT: each entry whose accessed time is earlier than its created time (a copy sets the
    access time, so it was carried over by a tool, set by hand, or a clock changed), at the access time's resolution
    (a day on FAT, 2 s on exFAT) and on the same clock (exFAT times with and without a UTC offset are not compared):
    the flag `times` gives each entry, listed for the volume (the cdexp MCP server's carried-over ask). From the
    index alone, deleted entries too."""
    import time

    from .. import timecheck, zoneofrecord

    started = time.perf_counter()
    fs_type = session.volume.fs_type
    if opts.only or getattr(opts, "history", False) or getattr(opts, "also", None):
        raise SystemExit(f"--only, --history and --also are NTFS checks; on {fs_type.upper()} check-times compares "
                         f"each entry's accessed time with its created time")
    root = session.entry(opts.path)["path"]
    query = "SELECT * FROM entries WHERE btime IS NOT NULL AND atime IS NOT NULL"
    params: tuple = ()
    if root != "/":
        query += " AND (path = ? OR substr(path, 1, ?) = ?)"
        params = (root, len(root) + 1, root + "/")
    findings, checked = [], 0
    for row in session.index.db.execute(query, params):
        checked += 1
        said = zoneofrecord.times(row, fs_type, None)
        for key, value in said.items():
            if isinstance(value, dict) and value.get("flag"):
                shown = lambda ns: cli._time_full(int(ns), True)  # noqa: E731
                findings.append(timecheck.Finding(
                    f"{fs_type}-order", row["ref"], row["path"] + (" (deleted)" if row["deleted"] else ""),
                    f"{value['flag']} (accessed {shown(row['atime'])}, created {shown(row['btime'])}, both as "
                    f"written)"))
    summary = {"volume": session.volume.label, "path": root, "copies": [],
               "coverage": {fs_type: {"entries checked": checked, "accessed before created": len(findings)}}}

    def as_text(rows, summary):
        rows = list(rows)
        yield f"{fs_type}: " + "; ".join(f"{k} {v}" for k, v in summary["coverage"][fs_type].items()) + "\n"
        yield f"{len(rows)} finding(s)" + (":" if rows else "") + "\n"
        for f in sorted(rows, key=lambda f: f["path"]):
            yield (f"[{f['check']}] {f['severity']}: {cli._shown(f['path'], path=True)}  @{f['ref']}\n"
                   f"    {cli._printable(f['detail'])}\n")

    def as_json(rows, summary):
        yield json.dumps({"volume": summary["volume"], "path": summary["path"], "coverage": summary["coverage"],
                          "findings": list(rows)}, indent=2) + "\n"

    result = Result("check-times", FINDING_COLUMNS, [vars(f) for f in findings],
                    {"txt": as_text, "json": as_json}, summary)
    result.notes.append(f"{checked} entries with both times; {len(findings)} accessed before created; "
                        f"{time.perf_counter() - started:.1f} s")
    return result


def _check_times_apfs(session, opts) -> Result:
    """check-times on APFS: each entry's four times against each other and against its date_added, which no API
    sets. From the index alone."""
    import time

    from .. import timecheck

    started = time.perf_counter()
    if opts.only or getattr(opts, "history", False) or getattr(opts, "also", None):
        raise SystemExit("--only, --history and --also are NTFS checks; on APFS check-times compares each entry's "
                         "times with each other and with when it was added to its folder")
    root = session.entry(opts.path)["path"]
    query = "SELECT path, ref, kind, btime, mtime, ctime, added FROM entries WHERE deleted = 0"
    params: tuple = ()
    if root != "/":
        query += " AND (path = ? OR substr(path, 1, ?) = ?)"
        params = (root, len(root) + 1, root + "/")
    findings, checked, without_added = [], 0, 0
    for path, ref, kind, b, m, c, added in session.index.db.execute(query, params):
        b, m, c, added = (None if v is None else int(v) for v in (b, m, c, added))
        if b is None:
            continue
        checked += 1
        shown = lambda ns: cli._time_full(ns, True)  # noqa: E731
        if m is not None and m < b:
            findings.append(timecheck.Finding("apfs-order", ref, path, f"modified {shown(m)} before it was created "
                                              f"{shown(b)}: macOS never writes this (its birth time follows an "
                                              f"earlier modified time), so the times were set another way"))
        if c is not None and c < b:
            findings.append(timecheck.Finding("apfs-order", ref, path, f"changed {shown(c)} before it was created "
                                              f"{shown(b)}: the change time cannot be set through macOS"))
        if added is None:
            without_added += 1
            continue
        if c is not None and c < added - 1_000_000_000:
            findings.append(timecheck.Finding("apfs-added", ref, path, f"changed {shown(c)} before it was added to "
                                              f"its folder {shown(added)}: creating, copying or moving it there "
                                              f"changes it, so its change time was set back, or it came by another "
                                              f"way (seen once on a clean Mac: a system cleanup file)", "note"))
        if kind != "dir" and b % 1_000_000_000 == 0 and b < added - APFS_ADDED_SLACK_NS:
            findings.append(timecheck.Finding(
                "apfs-added", ref, path, f"created {shown(b)} (a whole second) but added to its folder {shown(added)}: "
                f"a forged creation time looks like this, and so does a file an installer or archive put here",
                "note"))
    summary = {"volume": session.volume.label, "path": root, "copies": [],
               "coverage": {"apfs": {"entries checked": checked, "without date_added": without_added}}}

    def as_text(rows, summary):
        rows = list(rows)
        yield "apfs: " + "; ".join(f"{k} {v}" for k, v in summary["coverage"]["apfs"].items()) + "\n"
        yield f"{len(rows)} finding(s)" + (":" if rows else "") + "\n"
        for f in sorted(rows, key=lambda f: (f["path"], f["check"])):
            yield (f"[{f['check']}] {f['severity']}: {cli._shown(f['path'], path=True)}  @{f['ref']}\n"
                   f"    {cli._printable(f['detail'])}\n")

    def as_json(rows, summary):
        yield json.dumps({"volume": summary["volume"], "path": summary["path"], "coverage": summary["coverage"],
                          "findings": list(rows)}, indent=2) + "\n"

    result = Result("check-times", FINDING_COLUMNS, [vars(f) for f in findings],
                    {"txt": as_text, "json": as_json}, summary)
    result.notes.append(f"{time.perf_counter() - started:.1f} s")
    return result


def _duration(seconds: float) -> str:
    """A rough duration for a progress line: 40 s, 12 min, 2.5 h."""
    if seconds < 90:
        return f"{max(1, round(seconds))} s"
    if seconds < 5400:
        return f"{round(seconds / 60)} min"
    return f"{seconds / 3600:.1f} h"


def _check_aff(image, log, volumes=None) -> Result:
    """An AFF image checked whole: every page decompressed, and the MD5, SHA-1 and SHA-256 of the media against the
    ones aimage stored (see cdexp/aff.py)."""
    from ..aff import AffReadError

    hashes = {"md5": bulkhash.md5(usedforsecurity=False), "sha1": bulkhash.sha1(usedforsecurity=False), "sha256": bulkhash.sha256(), "sha384": bulkhash.sha384()}
    rows, damaged = [], 0
    total = -(-image.size // image.page_size)
    step = max(1, total // 20)
    for n in range(total):
        if n % step == 0:
            log(f"checking page {n} of {total} ({100 * n // total}%)")
        try:
            data = image.page(n)
        except AffReadError as exc:
            damaged += 1
            data = bytes(min(image.page_size, image.size - n * image.page_size))
            rows.append({"offset": n * image.page_size, "length": len(data), "what": f"damaged page: {exc}",
                         "finding": True})
        for h in hashes.values():
            h.update(data)
    for first, count in image.missing:
        start = first * image.page_size
        rows.append({"offset": start, "length": min(count * image.page_size, image.size - start), "finding": True,
                     "what": (f"page {first}" if count == 1 else f"pages {first}-{first + count - 1}")
                             + " not in the file (read as zeros)"})
    evidence = image.aff_evidence
    verdicts, computed = {}, {k: h.hexdigest() for k, h in hashes.items()}
    for name, value in computed.items():
        stored = evidence.get(name)
        verdicts[name] = ("not stored in the image" if not stored else
                          "matches" if stored == value else f"DIFFERS (stored {stored})")
        if stored and stored != value:
            rows.append({"offset": 0, "length": image.size, "finding": True, "whole": True,
                         "what": f"the {name.upper()} of the media differs from the one stored at acquisition"})
    rows.sort(key=lambda r: r["offset"])
    if volumes is not None and any(r["length"] and not r.get("whole") for r in rows):
        log("naming the files in the damaged ranges")
        place_findings(rows, volumes, log)
    summary = {"image": image.describe(), "pages checked": total, "damaged pages": damaged,
               "pages not in the file": image.missing_pages,
               **{k: v for k, v in computed.items()}, **{f"{k} check": v for k, v in verdicts.items()},
               "verified": damaged == 0 and not image.missing and "DIFFERS" not in str(verdicts)
                           and any(evidence.get(k) for k in computed)}

    def as_text(rows, summary):
        for key, value in summary.items():
            if value not in (None, ""):
                yield f"{key}: {cli._printable(str(value))}\n"
        for r in rows:
            yield f"! {r['offset']:>16} +{r['length']:<12} {cli._printable(r['what'])}\n"
            if r.get("files"):
                yield f"  {'':>16}  {'':<12} files: {cli._printable(r['files'])}\n"

    def as_json(rows, summary):
        yield json.dumps({**summary, "findings": [{k: v for k, v in r.items() if k != "whole"} for r in rows]},
                         indent=2) + "\n"

    return Result("check-image", [("offset", "offset"), ("length", "length"), ("what", "what"), ("files", "files")],
                  rows, {"txt": as_text, "json": as_json}, summary)


FORK_PIECE = 4 << 20
DMG_BATCH = 64              # chunks of a DMG fetched ahead at once


def _check_udif(image, log, volumes=None) -> Result:
    """A DMG checked whole, as `hdiutil verify` does: every chunk decompressed, the CRC-32 of each partition's data against
    the one stored with its chunk table, the CRC-32 of those against the trailer's, and the data fork's where one is stored, which
    hdiutil does not compare (tried 2026-12-27; cdexp/udif.py). A chunk marked "ignored" holds what hdiutil left out, and is in no checksum."""
    import time
    import zlib

    from ..udif import CRC32, IGNORE, ZERO, UdifReadError, crc32_of_zeros
    from ..unread import damage

    rows, damaged, done, ignored, matching, verdicts = [], 0, 0, 0, 0, {}
    total = sum(len(t.chunks) for t in image.tables)
    last_said = time.monotonic()
    log(f"checking {total} chunks")

    def judged(stored: tuple[int, int], computed: int | None) -> str:
        if stored[0] == 0:
            return "not stored in the image"
        if stored[0] != CRC32:
            return f"not checked: its type is {stored[0]}, not CRC-32"
        if computed is None:
            return "not checked: not all of its data could be read"
        return "matches" if computed == stored[1] else f"DIFFERS (stored {stored[1]:08x}, computed {computed:08x})"

    for number, table in enumerate(image.tables, 1):
        crc, whole = 0, True
        for n, chunk in enumerate(table.chunks):
            if n % DMG_BATCH == 0:
                image.prefetch_ranges([(c.sector * 512, c.sectors * 512) for c in table.chunks[n:n + DMG_BATCH]
                                       if c.kind not in (ZERO, IGNORE)])
            if time.monotonic() - last_said >= PROGRESS_SECONDS:
                log(f"checking chunk {done} of {total} ({100 * done // total}%)")
                last_said = time.monotonic()
            done += 1
            size = chunk.sectors * 512
            if chunk.kind == IGNORE:
                ignored += size
            elif chunk.kind == ZERO:
                crc = crc32_of_zeros(crc, size)
            else:
                try:
                    crc = zlib.crc32(image.chunk_bytes(chunk), crc)
                except OSError as exc:
                    if not isinstance(exc, UdifReadError) and damage(exc) is None:
                        raise               # the source did not answer: not the image's damage
                    whole, damaged = False, damaged + 1
                    rows.append({"offset": chunk.sector * 512, "length": size, "finding": True, "what": f"damaged chunk: {exc}"})
        name = f"partition {number}" + (f" ({table.name.strip()})" if table.name.strip() else "")
        verdicts[name] = judged(table.stored, crc if whole else None)
        matching += verdicts[name] == "matches"
        if "DIFFERS" in verdicts[name]:
            rows.append({"offset": table.sector * 512, "length": table.sectors * 512, "finding": True, "whole": True,
                         "what": f"the CRC-32 of {name} differs from the one stored with it"})
    kept = b"".join(t.stored[1].to_bytes(4, "big") for t in image.tables if t.stored[0] == CRC32)
    all_kept = all(t.stored[0] == CRC32 for t in image.tables)
    master = judged(image.master_stored, zlib.crc32(kept) if all_kept else None)
    if not all_kept and master.startswith("not checked: not all"):
        master = "not checked: not every partition has a CRC-32"
    forks = []
    for at, left, stored in image.forks:        # one, or one in each part of a segmented image
        crc = 0
        while left > 0 and stored[0] == CRC32:
            try:
                image.fh.seek(at)
                piece = image.fh.read(min(FORK_PIECE, left))
            except OSError as exc:
                if damage(exc) is None:
                    raise
                piece = b""
            if not piece:
                break
            crc, at, left = zlib.crc32(piece, crc), at + len(piece), left - len(piece)
            if time.monotonic() - last_said >= PROGRESS_SECONDS:
                log(f"checking the data fork, {left} bytes left")
                last_said = time.monotonic()
        forks.append(judged(stored, None if left else crc))
    fork = forks[0] if len(set(forks)) == 1 else "; ".join(f"part {n}: {verdict}" for n, verdict in enumerate(forks, 1))
    for what, verdict in (("the partitions' checksums", master), ("the data fork", fork)):
        if "DIFFERS" in verdict:
            rows.append({"offset": 0, "length": image.size, "finding": True, "whole": True,
                         "what": f"the CRC-32 of {what} differs from the one in the image's trailer"})
    rows.sort(key=lambda r: r["offset"])
    if volumes is not None and any(not r.get("whole") for r in rows):
        log("naming the files in the damaged ranges")
        place_findings(rows, volumes, log)
    bad = "; ".join(f"{name}: {verdict}" for name, verdict in list(verdicts.items())[:MAX_VERDICTS] if verdict != "matches")
    summary = {"image": image.describe(), "chunks checked": done, "damaged chunks": damaged,
               "bytes marked ignored": ignored, "partition checksums": f"{matching} of {len(verdicts)} match" + (f" ({bad})" if bad else ""),
               "master checksum": master, "data fork checksum": fork,
               "verified": not rows and matching == len(verdicts) > 0 and not master.startswith("not checked")
                           and "not checked" not in fork}

    def as_text(rows, summary):
        for key, value in summary.items():
            yield f"{key}: {cli._printable(str(value))}\n"
        for r in rows:
            yield f"! {r['offset']:>16} +{r['length']:<12} {cli._printable(r['what'])}\n"
            if r.get("files"):
                yield f"  {'':>16}  {'':<12} files: {cli._printable(r['files'])}\n"

    def as_json(rows, summary):
        yield json.dumps({**summary, "findings": [{k: v for k, v in r.items() if k != "whole"} for r in rows]},
                         indent=2) + "\n"

    result = Result("check-image", [("offset", "offset"), ("length", "length"), ("what", "what"), ("files", "files")],
                    rows, {"txt": as_text, "json": as_json}, summary)
    result.notes.append("A CRC-32 shows damage, not whether somebody changed the image: anybody can compute it again")
    return result


MAX_VERDICTS = 1000         # partitions whose checksum does not match, named in the summary


def _check_aff4(image, log, volumes) -> Result:
    """An AFF4 image checked whole: every chunk of every image stream read (a damaged one is a finding), and each
    stream's hashes (aff4:hash: MD5, SHA-1, SHA-256, SHA-512, BLAKE2b, whichever it stores) computed from them; and
    the map's ranges of aff4:UnreadableData, which the acquisition could not read, named. Where the image was made
    with AFF4's hash-based imaging, each chunk against the hashes stored for it, each stream's hash of those block
    hashes, the map's own hashes, the block-map hash built from them, and the image's hash (one container's block-map
    hash, or over a striped set's, ordered by map), as pyaff4's validator builds them."""
    import hashlib
    import time

    from ..aff4 import (AFF4, BLOCK_HASH_ORDER, MAP_ENTRY, MAX_IDX, MAX_MAP_ENTRIES, MAX_MAP_PATH, Aff4ReadError, Literal,
                       _ImageStream, _Map, _types)

    rows, verdicts, computed, damaged, chunks = [], {}, {}, 0, 0
    names = {"md5": "md5", "sha1": "sha1", "sha256": "sha256", "sha384": "sha384", "sha512": "sha512",
             "blake2b": "blake2b"}

    def kind(value) -> str | None:
        """A stored hash's algorithm, from its datatype (aff4:SHA512, aff4:blockMapHashSHA512, aff4:Blake2b, ...)."""
        name = str(getattr(value, "datatype", "") or "").rpartition("#")[2].lower().replace("blockmaphash", "")
        return name if name in names else None

    def block_map_hash(local, node, algorithm: str):
        """A container's block-map hash in one algorithm: its stream's block hashes' digests, in BLOCK_HASH_ORDER,
        then its map's point, index and path hashes as stored (as pyaff4's validator builds it)."""
        h = hashlib.new(algorithm, usedforsecurity=False)
        for algo in BLOCK_HASH_ORDER:
            if algo in block_hashes_hash[local]:
                h.update(block_hashes_hash[local][algo][0].digest())
        for predicate in ("mapPointHash", "mapIdxHash", "mapPathHash"):
            for value in stored_values(node, predicate):
                h.update(bytes.fromhex(str(value)))
        return h

    def stored_values(node, predicate):
        return [v for v in node.get(AFF4 + predicate, []) if isinstance(v, Literal) and kind(v)]

    block_hashes_hash: dict = {}        # stream URN -> {algo: hashlib object over that algo's chunk digests}
    bad_blocks: dict = {}               # stream URN -> chunks whose stored block hash differs
    began = last_said = time.monotonic()
    for stream in [s for s in image._all_streams() if isinstance(s, _ImageStream)]:
        hashes = {k: bulkhash.new(names[k], usedforsecurity=False) for k in stream.hashes if k in names}
        algos = stream.block_hash_algos()
        stream_node = image.graph.get(stream.urn, {})
        outer = {}
        for algo in algos:              # the hash each algorithm's chunk digests are hashed with, from what is stored
            node = image.graph.get(f"{stream.urn}/blockhash.{algo}", {})
            stored = stored_values(node, "hash") or [v for v in stored_values(stream_node, "blockHashesHash")
                                                     if kind(v) == algo]
            if stored:
                outer[algo] = (hashlib.new(names[kind(stored[0])], usedforsecurity=False), str(stored[0]).lower())
        block_hashes_hash[stream.urn] = outer
        total = -(-stream.size // stream.chunk)
        for n in range(total):
            now = time.monotonic()
            if n == 0 or now - last_said >= PROGRESS_SECONDS:
                log(f"checking {stream.urn}: chunk {n} of {total}")
                last_said = now
            try:
                data = stream.chunk_data(n)
            except Aff4ReadError as exc:
                damaged += 1
                data = bytes(min(stream.chunk, stream.size - n * stream.chunk))
                rows.append({"offset": None, "length": len(data), "what": f"damaged chunk: {exc}", "finding": True,
                             "whole": True})
            for h in hashes.values():
                h.update(data)
            for algo, pattern in algos.items():
                digest = bulkhash.new(names[algo], data, usedforsecurity=False).digest()
                if algo in outer:
                    outer[algo][0].update(digest)
                stored = stream.stored_block_hash(n, algo, pattern)
                if stored is not None and stored != digest:
                    bad = bad_blocks.setdefault(stream.urn, [])
                    if not bad or bad[-1] != n:             # one chunk, whichever of its algorithms differ
                        bad.append(n)
                        if len(bad) <= 20:
                            rows.append({"offset": None, "length": len(data), "finding": True, "whole": True,
                                         "what": f"chunk {n} of stream {stream.urn}: its stored {algo.upper()} "
                                                 f"block hash differs from its data"})
            chunks += 1
        for name, h in hashes.items():
            value, stored = h.hexdigest(), stream.hashes[name].lower()
            computed[f"{stream.urn} {name}"] = value
            verdicts[f"{stream.urn} {name}"] = "matches" if value == stored else f"DIFFERS (stored {stored})"
            if value != stored:
                rows.append({"offset": None, "length": stream.size, "finding": True, "whole": True,
                             "what": f"the {name.upper()} of stream {stream.urn} differs from the one stored"})
        for name in sorted(set(stream.hashes) - set(names)):
            verdicts[f"{stream.urn} {name}"] = "not checked (a hash this does not compute)"
        if algos:
            verdicts[f"{stream.urn} block hashes"] = (
                f"{len(bad_blocks.get(stream.urn, []))} of {total} chunk(s) differ from their stored hashes"
                if bad_blocks.get(stream.urn) else f"matches ({total} chunk(s) x {len(algos)} algorithm(s))")
        for algo, (h, stored) in outer.items():
            verdicts[f"{stream.urn} {algo} block hashes hash"] = "matches" if h.hexdigest() == stored else \
                f"DIFFERS (stored {stored})"
    # The maps' hashes and the block-map hash (AFF4's hash-based imaging; pyaff4's block_hasher): mapPointHash over the
    # map member, mapIdxHash over idx, mapPathHash over mapPath, mapHash over the three together; the block-map hash
    # over each block hashes hash (MD5, SHA-1, SHA-256, SHA-512, BLAKE2b, in that order) and the point, idx and path
    # hashes as stored. Evimetry 2.x stores the block-map hash as the map's blockHashesHash.
    block_maps = {}
    for urn, node in sorted(image.graph.items()):
        if AFF4 + "Map" not in _types(node) or urn not in image.where:
            continue
        wanted = stored_values(node, "blockMapHash") or (stored_values(node, "blockHashesHash") if image.prestd
                                                         else [])
        container = image.where[urn]
        # each part hashed in pieces, within the sizes the reader takes (the commit security review: they were read
        # whole, up to 1 GiB each)
        limits = {"map": MAX_MAP_ENTRIES * MAP_ENTRY.size, "idx": MAX_IDX, "mapPath": MAX_MAP_PATH}
        members = {part: container.member_for(urn, "/" + part) for part in limits}
        for predicate, which in (("mapPointHash", ("map",)), ("mapIdxHash", ("idx",)), ("mapPathHash", ("mapPath",)),
                                 ("mapHash", ("map", "idx", "mapPath"))):
            for value in stored_values(node, predicate):
                if any(members[w] is None for w in which if w != "mapPath") or \
                        (predicate == "mapPathHash" and members["mapPath"] is None):
                    continue
                h = hashlib.new(names[kind(value)], usedforsecurity=False)
                try:
                    for w in which:
                        if members[w] is not None:
                            container.hash_member(members[w], limits[w], [h])
                except Aff4ReadError as exc:
                    verdicts[f"{urn} {predicate}"] = f"not checked ({exc})"
                    continue
                verdicts[f"{urn} {predicate}"] = "matches" if h.hexdigest() == str(value).lower() else \
                    f"DIFFERS (stored {str(value).lower()})"
        if not wanted:
            continue
        streams = [str(t) for t in node.get(AFF4 + "dependentStream", []) + node.get(AFF4 + "contains", [])]
        local = next((t for t in streams if image.where.get(t) is container and t in block_hashes_hash), None)
        if local is None:
            verdicts[f"{urn} block-map hash"] = "not checked (no image stream of its own with block hashes)"
            continue
        block_maps[urn] = (local, node)     # its parts: hashed again in whatever algorithm a value asks (D-721)
        h = block_map_hash(local, node, names[kind(wanted[0])])
        verdicts[f"{urn} block-map hash"] = "matches" if h.hexdigest() == str(wanted[0]).lower() else \
            f"DIFFERS (stored {str(wanted[0]).lower()})"
    # Each image-level block-map hash in its own algorithm, under its own verdict: an unknown algorithm raised
    # KeyError and ended the check, and a second value in another algorithm was compared with the first one's hash,
    # a false DIFFERS overwriting the shared verdict (the engineering review's D-721)
    # Each key its own (a running number): a later value under a shared key overwrote an earlier verdict, a "matches"
    # able to hide a DIFFERS; each algorithm's hash made once and reused; at most MAX_IMAGE_HASHES values checked
    # (our commit security review of d355197b)
    computed_by_algo: dict = {}
    values = [v for v in image.image.get(AFF4 + "hash", []) if isinstance(v, Literal)
              and "blockmaphash" in str(v.datatype or "").lower()] if block_maps else []
    for number, value in enumerate(values[:MAX_IMAGE_HASHES]):
        algo = kind(value)
        key = "image hash (block-map)" if number == 0 else f"image hash (block-map, {algo or 'unknown'}, {number + 1})"
        if algo is None:
            verdicts[key] = (f"not checked (its algorithm, "
                             f"{cli._printable(str(getattr(value, 'datatype', '')).rpartition('#')[2])[:40]}, is not one "
                             f"cdexp computes)")
            continue
        if algo not in computed_by_algo:
            parts = [block_map_hash(local, node, names[algo]) for _, (local, node) in sorted(block_maps.items())]
            if len(parts) == 1:
                computed_by_algo[algo] = parts[0].hexdigest()
            else:                       # a striped set: over each container's, ordered by map URN (as pyaff4)
                top = hashlib.new(names[algo], usedforsecurity=False)
                for part in parts:
                    top.update(part.digest())
                computed_by_algo[algo] = top.hexdigest()
        got = computed_by_algo[algo]
        verdicts[key] = "matches" if got == str(value).lower() else f"DIFFERS (stored {str(value).lower()})"
    if len(values) > MAX_IMAGE_HASHES:
        verdicts["image hash (block-map), the rest"] = (f"not checked: {len(values) - MAX_IMAGE_HASHES} more value(s) "
                                                        f"past the first {MAX_IMAGE_HASHES}")
    unreadable = 0
    if isinstance(image.data, _Map):
        for start, n, _, target in image.data.entries:
            if getattr(image.data.targets[target], "urn", "") == AFF4 + "UnreadableData":
                unreadable += n
                last = rows[-1] if rows and rows[-1]["offset"] is not None else None
                if last and last["what"].startswith("not read at") and last["offset"] + last["length"] == start:
                    last["length"] += n                 # one row for adjacent ranges
                else:
                    rows.append({"offset": start, "length": n, "finding": True,
                                 "what": "not read at acquisition (aff4:UnreadableData)"})
    rows.sort(key=lambda r: (r["offset"] is None, r["offset"] or 0))
    if volumes is not None and any(r["offset"] is not None for r in rows):
        log("naming the files in the unreadable ranges")
        place_findings([r for r in rows if r["offset"] is not None], volumes, log)
    summary = {"image": image.describe(), "chunks checked": chunks, "damaged chunks": damaged,
               "bytes not read at acquisition": unreadable, **computed,
               **{f"{k} check": v for k, v in verdicts.items()},
               "stored hashes": len(verdicts) or "none (nothing to verify against)",
               "seconds": round(time.monotonic() - began, 1),
               "verified": damaged == 0 and bool(verdicts) and all(v.startswith("matches") for v in verdicts.values())}

    def as_text(rows, summary):
        for key, value in summary.items():
            if value not in (None, ""):
                yield f"{key}: {cli._printable(str(value))}\n"
        for r in rows:
            where = f"{r['offset']:>16}" if r["offset"] is not None else f"{'(stream)':>16}"
            yield f"! {where} +{r['length']:<12} {cli._printable(r['what'])}\n"
            if r.get("files"):
                yield f"  {'':>16}  {'':<12} files: {cli._printable(r['files'])}\n"

    def as_json(rows, summary):
        yield json.dumps({**summary, "findings": [{k: v for k, v in r.items() if k != "whole"} for r in rows]},
                         indent=2) + "\n"

    return Result("check-image", [("offset", "offset"), ("length", "length"), ("what", "what"), ("files", "files")],
                  rows, {"txt": as_text, "json": as_json}, summary)


def _check_sample(image, opts, log, volumes) -> Result:
    """check-image --sample: a chosen share of the chunks' own checksums, never a verification (cdexp/imagesample.py)."""
    from .. import imagesample

    try:
        share = imagesample.parse_share(opts.sample)
    except ValueError as exc:
        raise SystemExit(f"--sample: {exc}")
    rows, summary = imagesample.run(image, log, getattr(opts, "progress", None), share,
                                    getattr(opts, "seed", None), bool(getattr(opts, "resume", False)))
    if volumes is not None and any(r["offset"] is not None and r["length"] for r in rows):
        log("naming the files in the damaged ranges")
        place_findings([r for r in rows if r["offset"] is not None], volumes, log)

    def as_text(rows, summary):
        for key, value in summary.items():
            if value not in (None, ""):
                yield f"{key}: {cli._printable(str(value))}\n"
        for r in rows:
            where = f"{r['offset']:>16}" if r["offset"] is not None else f"{'(stream)':>16}"
            yield f"! {where} +{r['length']:<12} {cli._printable(r['what'])}\n"
            if r.get("files"):
                yield f"  {'':>16}  {'':<12} files: {cli._printable(r['files'])}\n"

    def as_json(rows, summary):
        yield json.dumps({**summary, "findings": rows}, indent=2) + "\n"

    return Result("check-image", [("offset", "offset"), ("length", "length"), ("what", "what"), ("files", "files")],
                  rows, {"txt": as_text, "json": as_json}, summary)


def run_check_image(disk, opts, log, volumes=None) -> Result:
    """An EnCase (E01) image checked whole: every chunk against its Adler-32, and the media's MD5 and SHA-1, as
    computed from the chunks, against the ones the acquisition stored (see cdexp/ewf.py). With `volumes` (see
    place_findings), each damaged range also names the files whose data is there."""
    from ..ewf import EwfReadError
    from ..udif import UdifDisk

    image = getattr(disk, "disk", disk)          # the GUI passes a view of the shared disk
    if getattr(opts, "sample", None) is not None:
        return _check_sample(image, opts, log, volumes)
    if getattr(opts, "resume", False) or getattr(opts, "seed", None) is not None:
        raise SystemExit("check-image: --resume and --seed go with --sample: the whole-image check cannot continue "
                         "where it stopped (the state of a hash cannot be saved)")
    if getattr(image, "aff_evidence", None) is not None:
        return _check_aff(image, log, volumes)
    if getattr(image, "aff4_evidence", None) is not None:
        return _check_aff4(image, log, volumes)
    if isinstance(image, UdifDisk):
        return _check_udif(image, log, volumes)
    evidence = getattr(image, "evidence", None)
    if evidence is None or not hasattr(image, "chunk_data"):
        raise SystemExit("check-image checks EnCase (E01), AFF and AFF4 images, and DMGs; this source is not one")
    import time

    # SHA-256 and SHA-384 of the media too, from the same read: E01 stores only MD5 and SHA-1 (collision-broken), so
    # a legacy image gains modern hashes the first time it is checked (the post-quantum evidence review, 2026-12-11)
    md5, sha1, sha256, sha384 = bulkhash.md5(usedforsecurity=False), bulkhash.sha1(usedforsecurity=False), bulkhash.sha256(), bulkhash.sha384()
    rows, damaged = [], 0
    total = len(image.chunks)
    step = max(1, total // 20)
    sector = evidence.media.bytes_per_sector
    began = last_said = time.monotonic()
    prefetch = getattr(image, "prefetch_ranges", None)

    def fetching(_done, _of):
        # called as each run of a batch comes in: the progress line, and so a GUI job's cancel, every 5 s while a
        # batch is fetched too (the cdexp MCP server's round r1109: a cancel at 1% had no effect, and the job held
        # the disk until every later call timed out)
        nonlocal last_said
        if time.monotonic() - last_said >= PROGRESS_SECONDS:
            log(f"checking chunk {i} of {total} ({100 * i // total}%), fetching the next {CHECK_BATCH} chunks")
            last_said = time.monotonic()

    for i in range(total):
        # Progress every 5% and at least every 5 s, which is also where a GUI job's cancel takes effect: on a remote
        # image 5% can take many minutes (the cdexp MCP server's round 30: "chunk 0 of 1,638,400" for 9.6 min, and a
        # cancel that waited for the next 5%)
        now = time.monotonic()
        if i % step == 0 or now - last_said >= PROGRESS_SECONDS:
            elapsed = now - began
            left = f", about {_duration(elapsed * (total - i) / i)} left" if i and elapsed > 1 else ""
            log(f"checking chunk {i} of {total} ({100 * i // total}%{left})")
            last_said = now
        if prefetch is not None and i % CHECK_BATCH == 0:     # the next chunks in one batch per segment (remote)
            prefetch([(i * image.chunk_size, CHECK_BATCH * image.chunk_size)], fetching)
        try:
            data = image.chunk_data(i)
        except EwfReadError as exc:
            damaged += 1
            data = bytes(min(image.chunk_size, image.size - i * image.chunk_size))   # hashed as zeros; reported
            rows.append({"offset": i * image.chunk_size, "length": len(data), "what": f"damaged chunk: {exc}",
                         "finding": True})
        for digest in (md5, sha1, sha256, sha384):
            digest.update(data)
    for first, count in evidence.errors:
        rows.append({"offset": first * sector, "length": count * sector, "finding": True,
                     "what": f"sectors {first}-{first + count - 1} could not be read when the image was made "
                             "(stored as zeros)"})
    computed = {"md5": md5.hexdigest(), "sha1": sha1.hexdigest()}
    verdicts = {}
    for name in ("md5", "sha1"):
        stored = getattr(evidence, name)
        verdicts[name] = ("not stored in the image" if not stored else
                          "matches" if stored == computed[name] else f"DIFFERS (stored {stored})")
        if stored and stored != computed[name]:
            rows.append({"offset": 0, "length": image.size, "finding": True, "whole": True,
                         "what": f"the {name.upper()} of the media differs from the one stored at acquisition"})
    if evidence.table_repairs:
        rows.append({"offset": 0, "length": 0, "finding": True,
                     "what": f"{evidence.table_repairs} chunk table(s) failed their checksum; their table2 copy "
                             "was used"})
    rows.sort(key=lambda r: r["offset"])
    if volumes is not None and any(r["length"] and not r.get("whole") for r in rows):
        log("naming the files in the damaged ranges")
        place_findings(rows, volumes, log)
    media = evidence.media
    summary = {"image": image.describe(), "segments": evidence.segments,
               "media": f"{image.size} bytes, {media.sector_count} sectors of {sector} bytes, "
                        f"{total} chunks of {image.chunk_size} bytes",
               "set GUID": media.guid, **{k: v for k, v in evidence.details.items()},
               "chunks checked": total, "damaged chunks": damaged,
               "md5": computed["md5"], "md5 check": verdicts["md5"],
               "sha1": computed["sha1"], "sha1 check": verdicts["sha1"],
               "sha256": sha256.hexdigest(), "sha384": sha384.hexdigest(),
               "modern hashes": "SHA-256 and SHA-384 computed now, from the chunks as read (E01 stores none to check "
                                "them against): keep them with the case; verified below rests on the MD5 and SHA-1 "
                                "stored at acquisition",
               "verified": damaged == 0 and not evidence.table_repairs and "DIFFERS" not in str(verdicts)
                           and bool(evidence.md5 or evidence.sha1)}

    def as_text(rows, summary):
        for key, value in summary.items():
            if value not in (None, ""):
                yield f"{key}: {cli._printable(str(value))}\n"
        for r in rows:
            yield f"! {r['offset']:>16} +{r['length']:<12} {cli._printable(r['what'])}\n"
            if r.get("files"):
                yield f"  {'':>16}  {'':<12} files: {cli._printable(r['files'])}\n"

    def as_json(rows, summary):
        yield json.dumps({**summary, "findings": [{k: v for k, v in r.items() if k != "whole"} for r in rows]},
                         indent=2) + "\n"

    return Result("check-image", [("offset", "offset"), ("length", "length"), ("what", "what"), ("files", "files")],
                  rows,
                  {"txt": as_text, "json": as_json}, summary)


def _fill_said(fill: dict) -> str:
    """A fill region's sectors by pattern, in one line of text."""
    said = ", ".join(f"{u['unit']} in {u['sectors']} sector(s) from {u['first_offset']}" for u in fill["by_sector"])
    if fill["other_units_sectors"]:
        said += f", further patterns in {fill['other_units_sectors']}"
    return f"fill by sector: {said}; {fill['runs_total']} run(s) of one pattern"


def run_check_disk(disk, opts, log, volumes=None) -> Result:
    """Space outside every partition: what was written there and what explains it (see cdexp/diskcheck.py). A Storage
    Spaces space's mirror copies that differ and stripes that do not match their parity lie inside its volumes: with
    `volumes` (see place_findings), each such range also names the files whose data is there."""
    from .. import diskcheck

    log("surveying the space outside the partitions")
    report = diskcheck.survey(disk)
    rows = [{"offset": r.start, "length": r.end - r.start,
             "nonzero": None if diskcheck.unreadable_kind(r.kind) else r.nonzero, "what": r.kind,
             "first_bytes": r.head[:16].hex(),
             "finding": diskcheck.unreadable_kind(r.kind) or diskcheck.unexplained_kind(r.kind) and r.nonzero > 0,
             "fill_pattern": {**(diskcheck.fill_pattern(r.head) or {}), **r.fill.said()} if r.fill else None}
            for r in report["regions"]]
    for row in rows:
        where = diskcheck.place(row["offset"], row["offset"] + row["length"], report["file_systems"])
        if where:
            row["placed"] = where
    mirror = None
    if getattr(disk, "copies", 1) > 1 and hasattr(disk, "compare_copies"):
        # A mirror (a Storage Spaces space, every slab's copies interleave by interleave; a Windows dynamic mirror,
        # its sides in 64 KiB units): where its copies differ.
        log(f"comparing the {disk.copies} copies of the mirror")
        mirror = disk.compare_copies()
        note = getattr(disk, "copies_note", "Storage Spaces; reads use the lowest-numbered copy")
        for offset, length in mirror:
            rows.append({"offset": offset, "length": length, "nonzero": None, "first_bytes": "",
                         "what": f"mirror copies differ ({note})", "finding": True})
    parity = None
    if getattr(disk, "parity", False) and hasattr(disk, "compare_parity"):
        # A Storage Spaces parity space: every stripe on the members against its parity.
        log("checking every stripe of the parity space against its parity")
        parity = disk.compare_parity()
        for (offset, length), (cell, column, guid) in zip(parity.ranges if parity else (),
                                                           parity.culprits if parity else ()):
            who = (f"; the cell that does not fit: member disk {guid.hex()}, column {column} ({cell})"
                   if guid is not None else f"; {cell}")
            rows.append({"offset": offset, "length": length, "nonzero": None, "first_bytes": "",
                         "what": "stripe does not match its parity (Storage Spaces: a member holds older data than "
                                 "the others, or a write was cut off; what reads return there depends on which "
                                 "members are given)" + who, "finding": True})
    inside = rows[len(report["regions"]):]          # the mirror and parity rows: ranges of the space itself
    if inside and volumes:
        log(f"naming the files in {len(inside)} range(s) of the space")
        place_findings(inside, volumes, log)
    chosen = [r for r in report["regions"] if r.nonzero and (opts.extract_all or diskcheck.unexplained_kind(r.kind))]
    extracted = diskcheck.extract(disk, chosen, Path(opts.extract)) if opts.extract and chosen else []
    summary = {"size": report["size"], "gpt": report["gpt"], "partitions": len(report["partitions"]),
               "written ranges from": report["written_from"],
               "unpartitioned bytes": report["unpartitioned"],
               # the regions' rows only: the mirror and parity rows after them are ranges inside the space's volumes,
               # and were counted as written outside partitions too (the engineering review's D-722)
               "written outside partitions": sum(r["length"] for r in rows[:len(report["regions"])]
                                                 if r["what"] != "written, all zeros"
                                                 and not diskcheck.unreadable_kind(r["what"])),
               "unexplained": f"{len(report['unexplained'])} region(s), "
                              f"{sum(r.end - r.start for r in report['unexplained'])} bytes",
               "file systems not listed": report["file_systems"], "extracted": extracted}
    unread = sum(r.end - r.start for r in report["unreadable"])
    # the rest of the space outside partitions, said, not left to be inferred (the MCP server's round r1218: on rm#2
    # the ~2.9 GB beside the 1 MiB found was taken to be zeros by a search of its own)
    if isinstance(report["unpartitioned"], int):
        rest = max(0, report["unpartitioned"] - summary["written outside partitions"] - unread)
        summary["outside partitions, the rest"] = (f"{rest} bytes read as zeros (or were never written)" if rest
                                                   else "none: every byte outside partitions is in a region above")
    from ..parts import cut_short, last_parts_missing

    incomplete = getattr(disk, "cdexp_incomplete", None) or last_parts_missing(disk) or cut_short(disk)
    if incomplete:                      # the disk is longer than was looked at
        summary["incomplete"] = incomplete
    from ..vmdk import compare_tables, tables_said

    tables = compare_tables(getattr(disk, "disk", disk), log)
    if tables is not None:              # a VMDK keeps the map of its grains twice
        summary["grain tables"] = tables_said(tables)
    if unread:
        summary["not readable"] = (f"{len(report['unreadable'])} region(s), {unread} bytes outside partitions: what "
                                   f"they hold is not known")
    if report["inside"]:
        summary["not readable in a volume"] = report["inside"]
    if mirror is not None:
        summary["mirror copies"] = (f"{len(mirror)} range(s) differ, {sum(n for _, n in mirror)} bytes" if mirror
                                    else f"all {disk.copies} copies agree")
    if parity is not None:
        if parity.ranges:
            named = {}
            for _cell, _column, guid in parity.culprits:
                if guid is not None:
                    named[guid] = named.get(guid, 0) + 1
            text = (f"{len(parity.ranges)} of {parity.checked} stripe(s) do not match their parity: a member may hold "
                    "data older than the others (Windows records nothing on disk that says which)")
            if named:
                text += "; the cell that does not fit is on " + ", ".join(
                    f"member disk {guid.hex()} in {n}" for guid, n in sorted(named.items(), key=lambda kv: -kv[1]))
                if sum(named.values()) < len(parity.ranges):
                    text += f", and on no one member in {len(parity.ranges) - sum(named.values())}"
                text += "; read without that member to see what the others hold"
                # the source to read it by, for each member named (the first, in the most stripes, the likeliest)
                without = [(guid, disk.without(guid)) for guid in sorted(named, key=lambda g: -named[g])] if hasattr(disk, "without") else []
                without = [(guid, source) for guid, source in without if source]
                if len(without) == 1:
                    summary["read without"] = without[0][1]
                elif without:
                    summary["read without"] = "; ".join(f"member disk {guid.hex()}: {source}"
                                                        for guid, source in without)
            elif parity.global_parity is None:
                text += ("; single parity cannot say which member (any one, rebuilt from the others, fits): read "
                         "without each in turn to compare")
            else:
                text += "; no one member's cell explains them"
        else:
            text = f"all {parity.checked} stripe(s) match their parity"
        if parity.global_parity is not None:
            text += f"; global (Reed-Solomon) parity {parity.global_parity}"
        summary["parity"] = text
    elif getattr(disk, "parity", False):
        summary["parity"] = ("not checked: a member is missing and its column is rebuilt from parity, so every stripe "
                             "matches by construction")

    def as_text(rows, summary):
        rows = list(rows)
        for key in ("partitions", "gpt", "written ranges from", "unpartitioned bytes", "written outside partitions",
                    "unexplained", "incomplete", "grain tables", "not readable", "not readable in a volume", "mirror copies", "parity", "read without"):
            if key in summary:
                yield f"{key}: {summary[key]}\n"
        for r in rows:
            if r["what"] == "written, all zeros":
                continue
            mark = "!" if r["finding"] else " "
            nonzero = " " * 17 if r["nonzero"] is None else f"{r['nonzero']:>8} non-zero"
            yield f"{mark} {r['offset']:>16} +{r['length']:<10} {nonzero}  {r['what']}" + \
                  (f"  [{r['first_bytes']}]" if r["finding"] and r["first_bytes"] else "") + \
                  (f"  files: {r['files']}" if r.get("files") else "") + \
                  (f"  in {r['placed']}" if r.get("placed") else "") + "\n"
            if r.get("fill_pattern"):
                yield f"{'':20}{_fill_said(r['fill_pattern'])}\n"
        for item in summary["extracted"]:
            yield f"extracted {item['offset']}+{item['length']} to {item['file']}  sha256={item['sha256']}\n"

    def as_json(rows, summary):
        yield json.dumps({**summary, "regions": list(rows)}, indent=2) + "\n"

    result = Result("check-disk", CHECK_DISK_COLUMNS
                    + ([("files", "files")] if any("files" in r for r in rows) else [])
                    + ([("placed", "placed")] if any("placed" in r for r in rows) else []),
                    rows, {"txt": as_text, "json": as_json}, summary)
    if report["unexplained"]:
        result.notes.append(f"{len(report['unexplained'])} unexplained region(s) with data outside the partitions "
                            f"(marked !); export them with --extract")
    if unread:
        result.notes.append(f"{unread} bytes outside the partitions could not be read (the rows `not readable`, marked "
                            f"!): what they hold is not known, and they are counted neither as written nor as zeros")
    if report["inside"]:
        result.notes.append(f"what was asked of the volumes themselves could not all be read: {report['inside']}. Where "
                            f"a volume's first sector is not read, its backup boot sector is not known by it; where "
                            f"sector 0 is not, neither is a partition table")
    if any("placed" in r for r in rows):
        result.notes.append("`placed` says where a region lies in a file system the partition table does not list, by "
                            "that file system's boot sector: it assumes the sector describes what was on the disk "
                            "there, and does not show whether the region's bytes are that file system's or were "
                            "written over it since")
    for found in report["file_systems"]:
        result.notes.append(f"a {found['fs']} file system the partition table does not list is at {found['offset']}"
                            + (" (only its backup boot sector is left)" if found["boot_sector_found"] != "yes" else "")
                            + (f", over partition {', '.join(found['overlaps'])}" if found["overlaps"] else "")
                            + (f" ({diskcheck.later_text(found['later'])})" if found.get("later") else "")
                            + f": open it with -v {found['volume']}")
    if mirror:
        how = getattr(disk, "copies_hint", "spaces:...#NAME,copy=N")
        result.notes.append(f"the copies of this mirror differ in {len(mirror)} range(s) (marked !): one copy has "
                            f"writes the other lacks; read each copy with {how}")
    return result
