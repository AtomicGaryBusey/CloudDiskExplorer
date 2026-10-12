"""Export files from a volume to a local folder, writing the same azvhd-manifest.csv as `azvhd cp`.

This mirrors the copy loop in cli.cmd_cp (the CLI is left untouched), adding progress reporting,
cancellation and a check that every output path stays inside the output folder.
"""

from __future__ import annotations

import csv
from datetime import datetime, timezone
from pathlib import Path

from .. import files
from ..blob import redact
from ..cli import _time
from .jobs import Job
from .state import ApiError, VolumeState, scrub

MANIFEST_COLUMNS = ["source", "volume", "path", "size", "md5", "sha1", "sha256", "deleted",
                    "btime", "mtime", "ctime", "atime", "extracted_at", "output"]


def collect_targets(state: VolumeState, paths: list[str], recursive: bool) -> list:
    """Resolve the requested paths to file entries, like `azvhd cp`."""
    targets = []
    with state.index_lock:
        index = state.require_index()
        for path in paths:
            entry = index.lookup(path)
            if entry is None:
                raise ApiError(404, f"not found: {path}", "not_found")
            if entry["kind"] == "dir":
                if not recursive:
                    raise ApiError(400, f"{path} is a directory (enable recursive)", "is_directory")
                targets.extend(row for row in index.walk(entry["path"]) if row["kind"] == "file")
            else:
                targets.append(entry)
    return targets


def export(job: Job, state: VolumeState, targets: list, output: Path, deleted: bool) -> str:
    disk_state = state.disk_state
    output.mkdir(parents=True, exist_ok=True)
    root = output.resolve()
    manifest_path = output / "azvhd-manifest.csv"
    new_manifest = not manifest_path.exists()
    source = redact(disk_state.source) if disk_state.source.startswith("http") else disk_state.source

    wanted = [entry for entry in targets if not entry["deleted"] or deleted]
    total_bytes = sum(entry["size"] or 0 for entry in wanted) or 1
    done_bytes = copied = 0
    errors: list[str] = []
    with open(manifest_path, "a", newline="") as manifest:
        writer = csv.writer(manifest)
        if new_manifest:
            writer.writerow(MANIFEST_COLUMNS)
        for n, entry in enumerate(wanted, 1):
            job.check_cancelled()
            job.update(f"[{n}/{len(wanted)}] {entry['path']}", done_bytes / total_bytes)
            destination = output / entry["path"].lstrip("/")
            if not destination.resolve().is_relative_to(root):
                errors.append(f"{entry['path']}: refusing to write outside the output folder")
                continue
            destination.parent.mkdir(parents=True, exist_ok=True)
            try:
                with state.fs_lock:
                    volume = state.open_volume()
                    with open(destination, "wb") as out:
                        result = files.extract(volume, disk_state.disk, entry, out)
            except Exception as exc:
                errors.append(scrub(f"{entry['path']}: {exc}"))
                continue
            done_bytes += entry["size"] or 0
            copied += 1
            writer.writerow([source, state.label, entry["path"], result["size"], result["md5"], result["sha1"],
                             result["sha256"], entry["deleted"], _time(entry["btime"]), _time(entry["mtime"]),
                             _time(entry["ctime"]), _time(entry["atime"]),
                             datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), str(destination)])
            manifest.flush()
    job.meta["errors"] = errors[:100]
    summary = f"Exported {copied} of {len(wanted)} file(s) to {output}"
    if errors:
        summary += f"; {len(errors)} failed (first: {errors[0]})"
    return summary
