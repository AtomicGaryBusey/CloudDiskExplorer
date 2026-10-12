"""Export files from a volume to a local folder, writing the same azvhd-manifest.csv as `azvhd cp`.

This mirrors cli._export (same columns; the "command" column says "gui"), adding what a server
needs: progress reporting, cancellation, and the volume's parser lock held per file so browsing and
downloads continue during a long export. Output paths come from files.safe_destination, so two
entries with the same path (a deleted file and its live replacement, hard links, same-named
orphans) never overwrite each other. tests/test_gui.py checks the header matches `azvhd cp`.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from .. import files
from ..blob import redact
from ..cli import _time
from ..files import safe_destination
from .jobs import Job
from .state import ApiError, VolumeState, resolve_entry, scrub

MANIFEST_COLUMNS = files.MANIFEST_COLUMNS
COMMAND = "gui"


def collect_targets(state: VolumeState, items: list, recursive: bool) -> list:
    """Resolve the requested items to file entries, like `azvhd cp`.

    Each item is a path, "@N" (MFT segment / inode N), or {"path": ..., "ref": N} to pick one of
    several entries sharing a path.
    """
    targets = []
    with state.index_lock:
        index = state.require_index()
        for item in items:
            path, ref = (item.get("path", ""), item.get("ref")) if isinstance(item, dict) else (item, None)
            entry = resolve_entry(index, str(path), ref)
            if entry is None:
                raise ApiError(404, f"not found: {path}", "not_found")
            if entry["kind"] == "dir":
                if not recursive:
                    raise ApiError(400, f"{path} is a directory (enable recursive)", "is_directory")
                targets.extend(row for row in index.walk(entry["path"]) if row["kind"] == "file")
            else:
                # Named explicitly: copied even if deleted, as `azvhd cp` does.
                targets.append({**dict(entry), "_explicit": True})
    return targets


def export(job: Job, state: VolumeState, targets: list, output: Path, deleted: bool) -> str:
    disk_state = state.disk_state
    output.mkdir(parents=True, exist_ok=True)
    manifest_path = output / "azvhd-manifest.csv"
    taken = {manifest_path.resolve()}  # a file named azvhd-manifest.csv on the disk must not clobber it
    source = redact(disk_state.source) if disk_state.source.startswith("http") else disk_state.source

    wanted = [entry for entry in targets
              if not entry["deleted"] or deleted or (isinstance(entry, dict) and entry.get("_explicit"))]
    total_bytes = sum(entry["size"] or 0 for entry in wanted) or 1
    done_bytes = copied = 0
    errors: list[str] = []
    manifest, write_row = files.open_manifest(manifest_path)
    with manifest:
        if len(wanted) > 1:  # fetch many small files in parallel batches first, like `azvhd cp`
            job.update(f"Prefetching {len(wanted)} files", None)
            try:
                with state.fs_lock:
                    files.prefetch_entries(state.open_volume(), disk_state.disk, wanted)
            except Exception as exc:  # only an optimisation; each file is still read below
                errors.append(scrub(f"prefetch: {exc}"))
        for n, entry in enumerate(wanted, 1):
            job.check_cancelled()
            job.update(f"[{n}/{len(wanted)}] {entry['path']}", done_bytes / total_bytes)
            try:
                destination = safe_destination(output, entry, taken)
                destination.parent.mkdir(parents=True, exist_ok=True)
                with state.fs_lock:
                    volume = state.open_volume()
                    with open(destination, "xb") as out:  # "x": never overwrite, even if raced
                        result = files.extract(volume, disk_state.disk, entry, out)
            except Exception as exc:
                errors.append(scrub(f"{entry['path']}: {exc}"))
                continue
            done_bytes += entry["size"] or 0
            copied += 1
            write_row([source, state.label, entry["path"], result["size"], result["md5"], result["sha1"],
                             result["sha256"], entry["deleted"], _time(entry["btime"]), _time(entry["mtime"]),
                             _time(entry["ctime"]), _time(entry["atime"]),
                             datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), str(destination),
                             entry["ref"], COMMAND, result.get("notes", "")])
            try:
                with state.fs_lock:
                    efs = files.export_efs_metadata(state.open_volume(), entry, output, taken)
            except Exception as exc:
                errors.append(scrub(f"{entry['path']}:$EFS: {exc}"))
                efs = None
            if efs:
                efs_path, efs_size, hashes = efs
                write_row([source, state.label, f"{entry['path']}:$EFS:$LOGGED_UTILITY_STREAM", efs_size,
                           hashes["md5"], hashes["sha1"], hashes["sha256"], entry["deleted"], _time(entry["btime"]),
                           _time(entry["mtime"]), _time(entry["ctime"]), _time(entry["atime"]),
                           datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), str(efs_path),
                           entry["ref"], COMMAND, "EFS metadata: the file's encrypted key blobs (DDF/DRF)"])
            manifest.flush()
    job.meta["errors"] = errors[:100]
    summary = f"Exported {copied} of {len(wanted)} file(s) to {output}"
    if errors:
        summary += f"; {len(errors)} failed (first: {errors[0]})"
    return summary
