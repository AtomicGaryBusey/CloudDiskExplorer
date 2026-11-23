"""macOS install history: what was installed, when and by what.

- /Library/Receipts/InstallHistory.plist: an array, one entry per install, oldest first: date, displayName,
  displayVersion, processName (installer, softwareupdated, Installer, App Store, ...), packageIdentifiers and
  contentType (config-data for Apple's security data updates). Entries stay after a package is removed.
- Package receipts, one property list per package (beside a .bom of its files): /private/var/db/receipts for
  packages installed on the Data volume, /Library/Apple/System/Library/Receipts for Apple's own. Each gives
  PackageIdentifier, PackageVersion, InstallDate, InstallPrefixPath, InstallProcessName, PackageFileName (URL-encoded)
  and InstallToken. `pkgutil --pkgs` lists the packages of both folders: on a macOS 27 Mac, its 182 were the 115 and
  67 receipts there, and `pkgutil --pkg-info` gave each one's version, volume, location and install time from them.
"""

from __future__ import annotations

from datetime import datetime, timezone
from urllib.parse import unquote

from . import plists

HISTORY = "/Library/Receipts/InstallHistory.plist"
RECEIPTS = ("/private/var/db/receipts", "/Library/Apple/System/Library/Receipts")
MAX_HISTORY = 64 << 20
MAX_RECEIPT = 1 << 20


def _ns(value) -> int | None:
    if not isinstance(value, datetime):
        return None
    return round(value.replace(tzinfo=timezone.utc).timestamp() * 1_000_000) * 1000


def _str(value) -> str | None:
    return value if isinstance(value, str) and value else None


def history(raw: bytes) -> list[dict]:
    """InstallHistory.plist's entries: {time (ns), name, version, process, content_type, packages}."""
    entries = plists.loads(raw)
    if not isinstance(entries, list):
        raise ValueError("not an install history (no array)")
    out = []
    for e in entries:
        if not isinstance(e, dict):
            continue
        packages = e.get("packageIdentifiers")
        out.append({"time": _ns(e.get("date")), "name": _str(e.get("displayName")),
                    "version": _str(e.get("displayVersion")), "process": _str(e.get("processName")),
                    "content_type": _str(e.get("contentType")),
                    "packages": list(dict.fromkeys(p for p in packages if isinstance(p, str)))
                    if isinstance(packages, list) else []})
    return out


def receipt(raw: bytes) -> dict | None:
    """A package receipt: {package, version, time (ns), prefix, process, package_file, token}; None if not one."""
    try:
        r = plists.loads(raw)
    except Exception:
        return None
    if not isinstance(r, dict) or not _str(r.get("PackageIdentifier")):
        return None
    name = _str(r.get("PackageFileName"))
    return {"package": r["PackageIdentifier"], "version": _str(r.get("PackageVersion")),
            "time": _ns(r.get("InstallDate")), "prefix": _str(r.get("InstallPrefixPath")),
            "process": _str(r.get("InstallProcessName")), "package_file": unquote(name) if name else None,
            "token": _str(r.get("InstallToken"))}
