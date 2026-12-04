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
from pathlib import Path

from .. import cli, private

DEFAULTS = {"confirm_known_bad": True, "reuse_unversioned_reads": False}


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
        out.update({k: v for k, v in saved.items() if k in DEFAULTS and isinstance(v, type(DEFAULTS[k]))})
    return out


def save(changes: dict) -> dict:
    """Apply `changes` (only known settings, of the right type: ValueError otherwise) and write the file
    privately; returns the settings now."""
    for key, value in changes.items():
        if key not in DEFAULTS:
            raise ValueError(f"no setting {key!r} (settings: {', '.join(DEFAULTS)})")
        if not isinstance(value, type(DEFAULTS[key])):
            raise ValueError(f"{key} must be {type(DEFAULTS[key]).__name__}")
    now = {**load(), **changes}
    private.mkdir(path().parent)
    temporary = path().with_suffix(".json.new")
    temporary.unlink(missing_ok=True)
    with os.fdopen(private.open_new(temporary, os.O_WRONLY | os.O_EXCL), "w", encoding="utf-8") as out:
        json.dump(now, out, indent=1)
    os.replace(temporary, path())
    return now
