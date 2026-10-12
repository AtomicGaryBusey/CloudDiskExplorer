"""Export files from a volume to a local folder, writing the same azvhd-manifest.csv as `azvhd cp`.

This mirrors the copy loop in cli.cmd_cp (the CLI is left untouched), adding progress reporting
and cancellation. Output paths come from safe_destination, so two index entries with the same path
(a deleted entry and the live file, hard links, same-named orphans) never overwrite each other.
"""

from __future__ import annotations

import csv
import re
from datetime import datetime, timezone
from pathlib import Path

from .. import files
from ..blob import redact
from ..cli import _time
from .jobs import Job
from .state import ApiError, VolumeState, scrub

MANIFEST_COLUMNS = ["source", "volume", "path", "size", "md5", "sha1", "sha256", "deleted",
                    "btime", "mtime", "ctime", "atime", "extracted_at", "output"]

_UNSAFE = re.compile(r'[\x00-\x1f\x7f/\\]')


def _safe_component(name: str) -> str:
    name = _UNSAFE.sub("_", name)
    return {"": "_", ".": "_", "..": "__"}.get(name, name)


def _safe_destination(out_dir: Path, entry, taken: set) -> Path:
    """A path under out_dir for this entry that no earlier entry (or existing file) is using.

    Each component is sanitized (no "..", ".", "/", "\\", NUL or control characters). On a clash the
    name gets " (deleted, ref N)" or " (ref N)", then a counter, before the extension. Chosen paths
    are added to `taken`.
    """
    root = Path(out_dir).resolve()
    parts = [_safe_component(p) for p in entry["path"].split("/") if p]
    if not parts:
        parts = ["_"]
    parent = root.joinpath(*parts[:-1])
    if not parent.resolve().is_relative_to(root):  # e.g. a symlink already in out_dir
        raise ValueError(f"{entry['path']}: output path escapes the output folder")
    name = parts[-1]
    stem, dot, ext = name.rpartition(".")
    if not stem:  # no extension, or a dotfile
        stem, dot, ext = name, "", ""
    ref = entry["ref"]
    tag = (f" (deleted, ref {ref})" if entry["deleted"] else f" (ref {ref})") if ref is not None else \
        (" (deleted)" if entry["deleted"] else "")
    candidates = [name] + ([f"{stem}{tag}{dot}{ext}"] if tag else [])
    counter = 2
    while True:
        for candidate in candidates:
            path = parent / candidate
            if path not in taken and not path.exists() and not path.is_symlink():
                taken.add(path)
                return path
        candidates = [f"{stem}{tag} ({counter}){dot}{ext}"]
        counter += 1


try:  # prefer the shared helper once it exists in azvhd.files, so `cp` and the GUI agree exactly
    from ..files import safe_destination
except ImportError:
    safe_destination = _safe_destination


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
    manifest_path = output / "azvhd-manifest.csv"
    taken = {manifest_path.resolve()}  # a file named azvhd-manifest.csv on the disk must not clobber it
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
