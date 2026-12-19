"""The GUI's settings, kept in the configuration folder (CONFIG/gui/settings.json) so a fresh install starts from
the defaults below and a setting an examiner changed stays changed across runs.

confirm_known_bad (on by default): ask before downloading a file a finished hash-set job matched to a known-bad
set, and mark such files in the folder view. Off, they download as any other file does, still marked.

reuse_unversioned_reads (off by default): for a web source with no strong version marker, give bytes already read
in this session again without asking the source. Off, every read asks the source, which is slow but never gives a
page from before a change. On, browsing is fast, and a change to the source after the first read is not seen. It
applies to a disk when it is opened, in the GUI and in the commands (blob.reuse_unversioned; the owner's decision
of 2026-12-04: the examiner's choice)."""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path

from .. import cli, private

MIB = 1 << 20
VIEWER_MIN, VIEWER_MAX = 1 * MIB, 100 * MIB      # the file viewer's cap (the owner's choice, 2026-12-18)
DEFAULTS = {"confirm_known_bad": True, "reuse_unversioned_reads": False, "viewer_max_bytes": 8 * MIB}
# settings with bounds: a value outside them is refused when saved, and read back as the default
BOUNDS = {"viewer_max_bytes": (VIEWER_MIN, VIEWER_MAX)}
# Each read-modify-write of these files, one at a time: two requests at once both unlinked and opened one fixed
# '.json.new' (O_EXCL: FileExistsError), or one replaced it after the other had removed it (FileNotFoundError), a
# 500 either way, and the later write could drop the earlier's change (the engineering review's D-810)
_WRITING = threading.RLock()


def path() -> Path:
    return cli.CONFIG / "gui" / "settings.json"


def load() -> dict:
    """The defaults, with what the file sets over them (a file that cannot be read or is not a JSON object: the
    defaults, so a damaged file never turns a safeguard off)."""
    out = dict(DEFAULTS)
    try:
        saved = json.loads(path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return out
    if isinstance(saved, dict):
        out.update({k: v for k, v in saved.items() if k in DEFAULTS and _fits(k, v)})
    return out


def _fits(key: str, value) -> bool:
    """`value` is of the setting's type (a bool is not an int here), and within its bounds where it has some."""
    if isinstance(value, bool) != isinstance(DEFAULTS[key], bool) or not isinstance(value, type(DEFAULTS[key])):
        return False
    low, high = BOUNDS.get(key, (None, None))
    return low is None or low <= value <= high


def save(changes: dict) -> dict:
    """Apply `changes` (only known settings, of the right type: ValueError otherwise) and write the file
    privately; returns the settings now."""
    for key, value in changes.items():
        if key not in DEFAULTS:
            raise ValueError(f"no setting {key!r} (settings: {', '.join(DEFAULTS)})")
        if not _fits(key, value):
            low, high = BOUNDS.get(key, (None, None))
            raise ValueError(f"{key} must be {type(DEFAULTS[key]).__name__}"
                             + (f" from {low} to {high}" if low is not None else ""))
    with _WRITING:
        now = {**load(), **changes}
        private.mkdir(path().parent)
        temporary = path().with_suffix(".json.new")
        temporary.unlink(missing_ok=True)
        with os.fdopen(private.open_new(temporary, os.O_WRONLY | os.O_EXCL), "w", encoding="utf-8") as out:
            json.dump(now, out, indent=1)
        os.replace(temporary, path())
    return now


# -- recently used case folders (the owner's decision of 2026-12-06): paths only, newest first ---------------------

MAX_RECENT_CASES = 10
MAX_RECENT_PATH = 4096


def recent_path() -> Path:
    return cli.CONFIG / "gui" / "recent-cases.json"


def recent_cases() -> list[dict]:
    """The case folders this GUI opened, newest first: {"dir", "opened" (UTC, ISO), "record" (the folder still holds
    a record)}. A file that cannot be read, or entries that are not, give nothing: the list is a convenience only."""
    from .. import case

    try:
        saved = json.loads(recent_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    out = []
    for item in saved if isinstance(saved, list) else []:
        if isinstance(item, dict) and isinstance(item.get("dir"), str) and isinstance(item.get("opened"), str) \
                and 0 < len(item["dir"]) <= MAX_RECENT_PATH and len(item["opened"]) <= 40:
            try:
                held = (Path(item["dir"]) / case.RECORD).is_file()
            except (OSError, ValueError):
                held = False
            out.append({"dir": item["dir"], "opened": item["opened"], "record": held})
        if len(out) >= MAX_RECENT_CASES:
            break
    return out


def _write_recent(items: list[dict]) -> None:
    with _WRITING:
        _write_recent_now(items)


def _write_recent_now(items: list[dict]) -> None:
    private.mkdir(recent_path().parent)
    temporary = recent_path().with_suffix(".json.new")
    temporary.unlink(missing_ok=True)
    with os.fdopen(private.open_new(temporary, os.O_WRONLY | os.O_EXCL), "w", encoding="utf-8") as out:
        json.dump([{"dir": i["dir"], "opened": i["opened"]} for i in items], out, indent=1)
    os.replace(temporary, recent_path())


def remember_case(folder: str) -> None:
    """Put a case folder first in the list (once), keeping the newest MAX_RECENT_CASES."""
    import datetime

    if not folder or len(folder) > MAX_RECENT_PATH:
        return
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with _WRITING:
        items = [{"dir": folder, "opened": now}] + [i for i in recent_cases() if i["dir"] != folder]
        _write_recent(items[:MAX_RECENT_CASES])


def forget_case(folder: str) -> list[dict]:
    """Take a case folder off the list (its folder and record are not touched); the list now."""
    with _WRITING:
        items = [i for i in recent_cases() if i["dir"] != folder]
        _write_recent(items)
    return recent_cases()

