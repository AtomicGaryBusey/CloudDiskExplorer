"""Export files from a volume to a local folder, writing the same cdexp-manifest.csv as `cdexp cp`.

This mirrors cli._export (same columns; the "command" column says "gui"), adding what a server
needs: progress reporting, cancellation, and the volume's parser lock held per file so browsing and
downloads continue during a long export. Output paths come from files.safe_destination, so two
entries with the same path (a deleted file and its live replacement, hard links, same-named
orphans) never overwrite each other. tests/test_gui.py checks the header matches `cdexp cp`.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

from .. import account, files, private
from ..blob import FAILED_REQUESTS, redact
from ..cli import AT_REF, REF_WITH_SEQUENCE, manifest_times, unread_note
from ..files import safe_destination
from .jobs import Job
from .state import ApiError, VolumeState, resolve_entry, scrub

MANIFEST_COLUMNS = files.MANIFEST_COLUMNS
COMMAND = "gui"


def collect_targets(state: VolumeState, items: list, recursive: bool, streams: bool = True,
                    folders: list | None = None, left: files.LeftOut | None = None, deleted: bool = True) -> list:
    """Resolve the requested items to file entries, like `cdexp cp`.

    Each item is a path, "@N" (MFT segment / inode N), or {"path": ..., "ref": N} to pick one of
    several entries sharing a path. The folders exported whole are put in `folders`, and what has no contents to copy in
    `left` (deleted entries below a folder only with `deleted`).
    """
    targets = []
    carved = []     # (path, ref, the not-found error): items the index lacks, looked for as carved entries below
    with state.fs_lock:
        fs_type = state.open_volume().fs_type   # NTFS alone skips system files' streams (exportable_streams)
    with state.index_lock:
        index = state.require_index()
        for item in items:
            path, ref = (item.get("path", ""), item.get("ref")) if isinstance(item, dict) else (item, None)
            stream = item.get("stream") if isinstance(item, dict) else None
            # a deleted row picked with no ref (an ext or XFS name from a folder's blocks) is not the live file at
            # its path (resolve_entry)
            entry = resolve_entry(index, str(path), ref,
                                  deleted=isinstance(item, dict) and item.get("deleted") is True)
            if entry is None:
                named = str(path or "")        # a path, not an "@N" ref: under a folder the index could not read?
                gap = unread_note(index, named) if named and not (
                    re.fullmatch(r"@\d+", named) or AT_REF.fullmatch(named) or REF_WITH_SEQUENCE.fullmatch(named)) else None
                carved.append((path, ref, ApiError(404, f"not found: {path}" + (f" ({gap})" if gap else ""),
                                                   "not_found", **({"unread": True} if gap else {}))))
                continue
            if stream:  # one alternate data stream (a search result such as dir:x.dll), always copied
                if stream not in json.loads(entry["streams"] or "{}"):
                    raise ApiError(404, f"no stream {stream!r} on {path}", "not_found")
                targets.append({**dict(entry), "_explicit": True, "_stream": stream})
                continue
            if entry["kind"] == "dir":
                if not recursive:
                    raise ApiError(400, f"{path} is a directory (enable recursive)", "is_directory")
                rows = [entry, *index.walk(entry["path"])]
                if folders is not None:
                    folders.append(entry["path"])
            else:
                # Named explicitly: copied even if deleted, as `cdexp cp` does.
                rows = [{**dict(entry), "_explicit": True}]
            for row in rows if left is not None else ():
                if row is not entry and (deleted or not row["deleted"] or entry["kind"] != "dir"):
                    left.look(row, fs_type, named=entry["kind"] != "dir")
            for row in rows:
                if files.exported_as_file(row):
                    targets.append(row)
                # Alternate data streams (also on directories) are exported as NAME[STREAM], as by `cdexp cp`
                # (not with streams=False, which is `cp --no-streams`).
                if streams:
                    names = [*files.exportable_streams(row, fs_type), *files.exportable_extras(row)]
                    targets.extend({**dict(row), "_stream": name} for name in names)
    # A directory entry the index lacks, by its offset (a file fat-orphans or udf-history recovered), as the entry
    # and download routes find it: export refused it as not found (the engineering review's D-813). carved_entry
    # takes fs_lock, so it is called with index_lock released (the order is fs_lock, then index_lock).
    for path, ref, not_found in carved:
        entry = state.carved_entry(path, ref)
        if entry is None:
            raise not_found
        if entry["kind"] == "dir":
            raise ApiError(400, f"{path} is a folder found by its directory entry: its files are exported by their "
                                f"own entries (fat-orphans, udf-history)", "is_directory")
        row = {**dict(entry), "_explicit": True}
        if files.exported_as_file(row):
            targets.append(row)
    return targets


def export(job: Job, state: VolumeState, targets: list, output: Path, deleted: bool, command: str = COMMAND,
           anchor=None, left: files.LeftOut | None = None, known_bad=None, compared=None) -> str:
    """`left`: what collect_targets left out. `known_bad`: the known-bad sets that a hash-set job matched contents of this SHA-256 to, or None. `compared`: how much of the volume such jobs looked up, of an index build (App.known_bad_compared). `anchor` (outdir.OutputDir): the output folder, already checked by the caller and held open. Every folder and
    file is then made relative to it, and no part of the output path is created or followed (the security review's
    H2/H3). It is closed when the export ends."""
    written = {"rows": 0, "not_whole": 0}
    failures = {"count": 0, "requests": []}
    try:
        with FAILED_REQUESTS.counted() as failures:
            return _export(job, state, targets, output, deleted, command, anchor, written, left or files.LeftOut(),
                           known_bad or (lambda sha256: None), compared or (lambda build: "no"))
    finally:
        if failures["count"]:       # as an analysis's
            job.meta["read_failures"] = failures["count"]
            job.meta["failed_reads"] = failures["requests"]
        # for the examination record, also of an export cancelled or stopped by an error: its rows are in the manifest
        if not written["rows"]:
            job.exports = []
        else:           # through the held folder where there is one: its path may name another by now
            from ..case import manifest_summary

            job.exports = [manifest_summary(output / "cdexp-manifest.csv", **written, anchor=anchor)]
        if anchor is not None:
            anchor.close()


def _export(job: Job, state: VolumeState, targets: list, output: Path, deleted: bool, command: str, anchor,
            written: dict, left: files.LeftOut, known_bad, compared) -> str:
    disk_state = state.disk_state
    if anchor is None:
        private.make_dirs(output)
    # safe_destination's own root: a destination's names below the folder. With a held folder the path is a name
    # for it and nothing more: it is not resolved, and nothing is looked up through it.
    root = Path(output) if anchor is not None else Path(output).resolve()

    def recorded(destination: Path) -> str:
        """What a manifest row gives as `output`. By path, that path. In a held folder, the names below it: the path
        the folder was given by may name something else by now (the security review: after a rename the rows named
        an empty decoy), so the row gives the place in the folder, and its notes which folder."""
        return str(destination) if anchor is None else destination.relative_to(root).as_posix()

    held = (f"{files.HELD_OUTPUT}, device {anchor.identity[0]} inode {anchor.identity[1]}"
            if anchor is not None else "")
    manifest_path = output / "cdexp-manifest.csv"
    # each output path: the path in the evidence it holds (a file named cdexp-manifest.csv must not clobber it)
    taken = files.Taken({(root / manifest_path.name if anchor is not None else manifest_path.resolve()): "cdexp's own manifest"})
    placed: dict = {}   # each file's evidence path: (its output path, whether it was renamed), for its streams
    # every URL in the source redacted, a composite's (chain:, inner:, parts:, spaces:...) too: only a source starting
    # with http was, so an inner:https://...?sig= wrote its signature into every manifest row (the engineering
    # review's D-304)
    from ..cli import _describe

    source = _describe(disk_state.source)

    wanted = [entry for entry in targets
              if not entry["deleted"] or deleted or (isinstance(entry, dict) and entry.get("_explicit"))]
    with state.fs_lock:
        wanted = files.reading_order(state.open_volume(), wanted)

    def size_of(entry) -> int:
        stream = entry.get("_stream") if isinstance(entry, dict) else None
        if stream == files.EA_TARGET:
            return json.loads(entry["ntfs"] or "{}").get("ea", 0)
        if stream == files.DIR_DATA_TARGET:
            return json.loads(entry["ntfs"] or "{}").get("dir_data", 0)
        if stream == files.BEFORE_RECALL_TARGET:
            return entry["size"] or 0
        return (json.loads(entry["streams"])[stream] if stream else entry["size"]) or 0

    total_bytes = sum(size_of(entry) for entry in wanted) or 1
    done_bytes = copied = 0
    errors: list[str] = []
    cut: list[str] = []         # copies of files whose archive is cut short inside them: kept, but not whole files
    matched: list[str] = []     # copies of files a hash-set job matched to a known-bad set: named, as nothing asked before
    partial: list[str] = []     # those, and every other copy that is not the whole file (write_row's answer)
    from .state import _not_pinned

    with state.index_lock:
        index = state.get_index()
        problems = [scrub(problem) for problem in index.problems()] if index is not None else []
        job.meta["known_bad_compared"] = compared(index.build_id() if index is not None else None)
    # how THIS disk's sources read, not every source the GUI has opened (the review of F2's note, 2026-12-04)
    manifest, write = files.open_manifest(manifest_path, anchor,
                                          sources=lambda: _not_pinned(disk_state.source, disk_state.disk),
                                          problems=problems)

    def write_row(*row, **more) -> str:
        why = write(*row, **more)
        written["rows"] += 1
        written["not_whole"] += bool(why)
        return why
    with state.fs_lock:
        fs_type = state.open_volume().fs_type
    zone = state.zone()         # FAT's times are its writer's wall clock (manifest_times)
    run = account.Account(stops=True, outer=job.account)

    def not_exported(entry, shown: str, reason: str) -> None:
        """The manifest alone must show the export is incomplete: a row for what was not copied."""
        try:
            times = manifest_times(entry, fs_type, zone)
        except Exception:
            times = ["", "", "", ""]
        write_row([source, state.label, shown, "", "", "", "", entry["deleted"], *times,
                   datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "", entry["ref"], command,
                   f"NOT EXPORTED: {scrub(reason)}"])

    not_tried = 0
    with manifest:
        for entry, why in left.named:
            errors.append(scrub(f"{entry['path']}: {why}"))
            not_exported(entry, entry["path"], why)
        mains = [entry for entry in wanted if not (isinstance(entry, dict) and entry.get("_stream"))]
        if len(mains) > 1:  # fetch many small files in parallel batches first, like `cdexp cp`
            job.update(f"Prefetching {len(mains)} files", None)
            try:
                with state.fs_lock, FAILED_REQUESTS.apart(once=True):
                    files.prefetch_entries(state.open_volume(), disk_state.disk, mains)
            except Exception:  # only an optimisation; each file is still read below, and says so if that fails
                pass
        for n, entry in enumerate(wanted, 1):
            job.check_cancelled()
            stream = entry.get("_stream", "") if isinstance(entry, dict) else ""
            shown = files.target_shown(entry["path"], stream)
            if run.stopped:         # each read would wait out its retries: the files left are named, and not tried
                not_exported(entry, shown, run.not_tried())
                not_tried += 1
                continue
            job.update(f"[{n}/{len(wanted)}] {shown}", done_bytes / total_bytes)
            created = None
            try:
                renamed: list[str] = []
                named = files.sidecar_target(output, entry, files.target_suffix(stream), placed, renamed, anchor) \
                    if stream else entry
                destination = safe_destination(output, named, taken, why=renamed, anchor=anchor)
                if not stream:
                    placed[str(entry["path"])] = (destination, bool(renamed))
                below = destination.relative_to(root).parts
                if anchor is None:
                    private.make_dirs(destination.parent)
                with state.fs_lock, account.use(run):
                    volume = state.open_volume()
                    # never overwrite, even if raced; private on Windows too
                    with (anchor.create(below) if anchor is not None
                          else private.create(files.io_path(destination))) as out:
                        created = files.io_path(destination)
                        result = files.extract(volume, disk_state.disk, entry, out,
                                               size=size_of(entry) if stream and stream not in
                                               files.EXTRA_TARGETS else None,
                                               ads=stream)
                        recovery = files.deleted_clusters(volume, entry, stream)
            except BaseException as exc:
                # A copy cut short (a read error, a cancel) must not stay behind looking like the file.
                if created is not None and anchor is not None:
                    anchor.remove(below)
                elif created is not None:
                    created.unlink(missing_ok=True)
                if isinstance(exc, account.Stopped):        # raised for the read that got no answer: this file's
                    exc = exc.__cause__
                if not isinstance(exc, Exception):
                    raise
                reason = f"{exc}" + (" (the partial copy was removed)" if created else "")
                errors.append(scrub(f"{shown}: {reason}"))
                not_exported(entry, shown, reason)
                manifest.flush()
                continue
            done_bytes += size_of(entry)
            copied += 1
            if result.get("cut_short"):
                cut.append(scrub(f"{shown}: {result['notes']}"))
            times = manifest_times(entry, fs_type, zone)
            sets = known_bad(result["sha256"])      # by what was copied, never by its path
            if sets:
                matched.append(scrub(f"{shown}: {sets}"))
            why = write_row([source, state.label, shown, result["size"], result["md5"], result["sha1"],
                             result["sha256"], entry["deleted"], *times,
                             datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), recorded(destination),
                             entry["ref"], command,
                             "; ".join(filter(None, [*renamed, result.get("notes", ""),
                                                     sets and f"matched a known-bad hash set ({scrub(sets)})", held]))],
                      sha384=result.get("sha384"), recovery=recovery, zeros=result.get("zeros"),
                        not_whole=result.get("not_whole", ""))
            if why:
                partial.append(scrub(f"{shown}: {why}"))
            if stream:
                manifest.flush()
                continue
            try:
                with state.fs_lock, account.use(run):
                    efs = files.export_efs_metadata(state.open_volume(), entry, output, taken, anchor)
            except (Exception, account.Stopped) as exc:
                errors.append(scrub(f"{entry['path']}:$EFS: {exc}"))
                efs = None
            if efs:
                efs_path, efs_size, hashes = efs
                write_row([source, state.label, f"{entry['path']}:$EFS:$LOGGED_UTILITY_STREAM", efs_size,
                           hashes["md5"], hashes["sha1"], hashes["sha256"], entry["deleted"], *times,
                           datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), recorded(efs_path),
                           entry["ref"], command, "; ".join(filter(None, [
                               "EFS metadata: the file's encrypted key blobs (DDF/DRF)", held]))],
                          sha384=hashes["sha384"])
            manifest.flush()
    job.meta["errors"] = errors[:100]
    if left.kinds:
        job.meta["left_out"] = dict(left.kinds)
    if cut:
        job.meta["cut_short"] = cut[:100]
    if partial:
        job.meta["not_whole"] = partial[:100]
    if matched:
        job.meta["known_bad"] = matched[:100]
    summary = f"Exported {copied} of {len(wanted)} file(s) to {output}"
    if anchor is not None:
        # Where the files are is the folder that was checked and held, whatever its path names by now.
        still = anchor.names_it()
        job.meta["output_identity"] = {"device": str(anchor.identity[0]), "inode": str(anchor.identity[1])}
        job.meta["output_path_names_it"] = still
        summary = (f"Exported {copied} of {len(wanted)} file(s) into the output folder held open (device "
                   f"{anchor.identity[0]}, inode {anchor.identity[1]}), which was given as {output}")
        if not still:
            summary += (". THAT PATH NO LONGER NAMES THIS FOLDER: the files are in the folder that was checked, and "
                        "where it is now is not known to cdexp")
    if private.keeps_access_lists(files.io_path(output)) is False:
        summary += ("; the folder is on a volume without access lists (FAT or exFAT?), so the files are readable by "
                    "every user of this computer")
    if partial:
        summary += f"; {len(partial)} not the whole file(s) copied from (first: {partial[0]})"
    if matched:
        summary += f"; {len(matched)} of them matched a known-bad hash set (first: {matched[0]})"
    if errors:
        summary += f"; {len(errors)} failed (first: {errors[0]})"
    if left.said():
        summary += f"; {left.said()}"
    if not_tried:
        summary += f"; {not_tried} {run.not_tried()}"
    return summary
