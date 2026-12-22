"""What a desktop.ini says Explorer should show its folder as: the CLSIDs in its [.ShellClassInfo] section
(learn.microsoft.com/windows/win32/shell/how-to-customize-folders-with-desktop-ini). A Recycle Bin's own has one; on
another folder the same line makes it look like a Recycle Bin or the Control Panel, and not like a folder of files.

Only what the file says: Windows reads it only for a folder with the read-only or system attribute."""

from __future__ import annotations

import re

NAME = "desktop.ini"
SECTION = ".shellclassinfo"
KEYS = ("CLSID", "CLSID2", "UICLSID")
MAX_READ = 64 << 10             # Windows' own are under 1 KB
GUID = re.compile(r"\{([0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12})\}")


def folder_classes(data: bytes) -> list[dict]:
    """[{"key", "clsid", "name"}] of a desktop.ini's bytes, each key's first value as Windows reads it; `name` is None
    for a CLSID cdexp does not know."""
    from .shellitems import SHELL_FOLDERS

    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = data.decode("utf-16", "replace")
    else:
        text = data.removeprefix(b"\xef\xbb\xbf").decode("latin-1")      # the keys and CLSIDs are ASCII in any code page
    found, inside = {}, False
    for line in re.split(r"[\r\n]+", text):
        line = line.strip(" \t\0")
        if line.startswith("["):
            inside = line[1:].partition("]")[0].strip().lower() == SECTION
            continue
        key, equals, value = line.partition("=")
        key = key.strip().upper()
        if inside and equals and key in KEYS and key not in found:
            guid = GUID.search(value)
            found[key] = guid[1].lower() if guid else None
    return [{"key": key, "clsid": found[key], "name": SHELL_FOLDERS.get(found[key])} for key in KEYS if found.get(key)]


def of_entry(volume, entry) -> list[dict]:
    """folder_classes of an index entry named desktop.ini; [] for any other, and where it cannot be read."""
    from . import files

    if entry["kind"] != "file" or not entry["size"] or entry["name"].lower() != NAME:
        return []
    try:
        fh = files.open_entry(volume, entry)[0]
        return folder_classes(fh.read(min(entry["size"], MAX_READ)))
    except Exception:
        return []


def said(row: dict) -> str:
    """One class in words, for stat."""
    return f"{row['name'] or 'a CLSID cdexp has no name for'} ({row['key']} {{{row['clsid']}}})"
