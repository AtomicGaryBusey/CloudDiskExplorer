"""A Linux root's system summary, for `cdexp system` (the MCP server's round r1212: "cdexp_system returns nothing
for Linux. The OS release and kernel had to be read by hand").

- the distribution: /etc/os-release (or /usr/lib/os-release), /etc/lsb-release, /etc/debian_version,
  /etc/redhat-release;
- the host name (/etc/hostname) and the zone (/etc/localtime and /etc/timezone, as `timezone` reads them);
- the kernels installed: /boot/vmlinuz-* and the folders of /lib/modules;
- each boot the kernel logged, with the kernel it ran: the "Linux version" line a boot writes at 0.000000 in
  /var/log/kern.log, syslog and messages, their rotated and .gz copies (a journald-only system keeps them in its
  journal, not read here: a note says so);
- dated clues to when the system was installed, each with what it is: /lost+found (made with the file system),
  /var/log/installer (Debian's and Ubuntu's installer), /etc/machine-id (written at the first boot), and
  /root/anaconda-ks.cfg (Red Hat's installer). Each is a file's own time, which whoever controls the system can set.

Every file is read from the volume, capped; nothing on the volume is trusted to be what it says.
"""

from __future__ import annotations

import re

from . import files

MAX_ETC_FILE = 1 << 20          # os-release, lsb-release, hostname and the like: larger is not read
MAX_LOG = 64 << 20              # a kernel log, decompressed: larger is not read
MAX_BOOTS = 2000
MAX_KERNELS = 500
MAX_LINE = 4096
LOGS = re.compile(r"^(?:kern\.log|syslog|messages|dmesg)(?:\.\d+)?(?:\.gz)?$")
# "May  4 17:44:59 host kernel: [    0.000000] Linux version 3.13.0-24-generic (buildd@...) ..." and rsyslog's
# "2016-05-04T17:44:59.123456+02:00 host kernel: ..."; dmesg's own file has no syslog prefix
BOOT = re.compile(r"^(?:(?P<when>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:?\d\d)?) "
                  r"(?P<host>\S{1,255}) kernel: )?\[\s*0\.000000\] Linux version (?P<kernel>\S{1,200})")
CLUES = (("/lost+found", "made with the file system (mkfs)"),
         ("/var/log/installer", "Debian's and Ubuntu's installer's logs"),
         ("/etc/machine-id", "written at the first boot (systemd)"),
         ("/root/anaconda-ks.cfg", "Red Hat's installer's answers"))


def _row(index, path: str):
    rows = [row for row in index.lookup_all(path) if not row["deleted"]]
    return rows[0] if rows else None


def _text(volume, disk, row, cap: int, notes: list) -> str | None:
    if row is None or row["kind"] != "file":
        return None
    if (row["size"] or 0) > cap:
        notes.append(f"{row['path']}: {row['size']} bytes, larger than {cap}; not read")
        return None
    try:
        data = b"".join(files.stream(volume, disk, row))
        if row["name"].endswith(".gz"):
            from . import packages
            data = packages.decompress(data, row["name"])[:cap]
        return data.decode("utf-8", "replace")
    except Exception as exc:     # a damaged or crafted file: one note, not a failure
        notes.append(f"{row['path']}: not read: {str(exc)[:200]}")
        return None


def key_values(text: str | None) -> dict:
    """KEY=value lines (os-release, lsb-release), quotes taken off."""
    found = {}
    for line in (text or "").splitlines()[:1000]:
        key, sep, value = line.partition("=")
        key = key.strip()
        if sep and re.fullmatch(r"[A-Z_][A-Z0-9_]{0,63}", key):
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            found.setdefault(key, value[:500])
    return found


def boots(text: str, source: str) -> list[dict]:
    found = []
    for line in text.splitlines():
        if len(line) > MAX_LINE or "Linux version" not in line:
            continue
        match = BOOT.match(line)
        if match:
            found.append({"logged": match["when"], "host": match["host"], "kernel": match["kernel"], "log": source})
    return found


def find_system(volume, disk, index) -> list[dict]:
    """[] where the volume is not a Linux root (no os-release, lsb-release or the like), else one finding."""
    notes: list = []
    release_row = _row(index, "/etc/os-release") or _row(index, "/usr/lib/os-release")
    lsb_row = _row(index, "/etc/lsb-release")
    debian_row, redhat_row = _row(index, "/etc/debian_version"), _row(index, "/etc/redhat-release")
    if not any(r is not None and r["kind"] in ("file", "symlink") for r in (release_row, lsb_row, debian_row,
                                                                             redhat_row)):
        return []
    if release_row is not None and release_row["kind"] == "symlink":     # Debian: /etc/os-release -> ../usr/lib/...
        release_row = _row(index, "/usr/lib/os-release")
    release = key_values(_text(volume, disk, release_row, MAX_ETC_FILE, notes))
    lsb = key_values(_text(volume, disk, lsb_row, MAX_ETC_FILE, notes))
    first = (lambda row: ((_text(volume, disk, row, MAX_ETC_FILE, notes) or "").strip().splitlines() or [None])[0])
    finding = {
        "system": "linux", "artifact": release_row["path"] if release_row is not None else None, "location": None,
        "name": release.get("PRETTY_NAME") or lsb.get("DISTRIB_DESCRIPTION") or None,
        "id": release.get("ID") or (lsb.get("DISTRIB_ID") or "").lower() or None,
        "version": release.get("VERSION") or lsb.get("DISTRIB_RELEASE") or None,
        "version_id": release.get("VERSION_ID") or lsb.get("DISTRIB_RELEASE") or None,
        "codename": release.get("VERSION_CODENAME") or lsb.get("DISTRIB_CODENAME") or None,
        "debian_version": first(debian_row), "redhat_release": first(redhat_row),
        "hostname": first(_row(index, "/etc/hostname")),
        "zone": None, "kernels": [], "boots": [], "boots_count": 0, "install_clues": [], "notes": notes}
    try:
        from . import timezone
        zone = timezone.unix(volume, disk, index)
        finding["zone"] = zone.get("name") if zone else None
    except Exception as exc:
        notes.append(f"the zone: not read: {str(exc)[:200]}")
    kernels = {}
    for folder, prefix in (("/boot", "vmlinuz-"), ("/lib/modules", ""), ("/usr/lib/modules", "")):
        row = _row(index, folder)
        if row is None or row["kind"] != "dir":
            continue
        for child in index.db.execute("SELECT * FROM entries WHERE deleted = 0 AND parent_path = ? ORDER BY name",
                                      (row["path"],)):
            if child["name"].startswith(prefix) and (prefix or child["kind"] == "dir") and len(kernels) < MAX_KERNELS:
                name = child["name"][len(prefix):]
                kernels.setdefault(name, []).append(child["path"])
    finding["kernels"] = [{"kernel": k, "found": v} for k, v in sorted(kernels.items())]
    found_boots, journal = [], _row(index, "/var/log/journal")
    for row in index.db.execute("SELECT * FROM entries WHERE deleted = 0 AND kind = 'file' AND parent_path = "
                                "'/var/log' ORDER BY path"):
        if LOGS.match(row["name"]):
            text = _text(volume, disk, row, MAX_LOG, notes)
            if text:
                found_boots += boots(text, row["path"])
    finding["boots_count"] = len(found_boots)
    finding["boots"] = found_boots[:MAX_BOOTS]
    if len(found_boots) > MAX_BOOTS:
        notes.append(f"{len(found_boots)} boots logged: the first {MAX_BOOTS} listed")
    if found_boots:
        notes.append("boots: the \"Linux version\" line each boot's kernel writes at 0.000000, as the logs have it: "
                     "syslog's time is the system's local clock without a year (the log file's own times bound it)")
    else:
        notes.append("boots: no \"Linux version\" line in /var/log's kern.log, syslog, messages or dmesg"
                     + (" (a journald system keeps them in /var/log/journal, not read here)" if journal is not None
                        else ""))
    for path, what in CLUES:
        row = _row(index, path)
        if row is not None:
            finding["install_clues"].append({"path": path, "what": what, "created": row["btime"],
                                             "modified": row["mtime"]})
    notes.append("install_clues: each file's own times (created where the file system keeps it); whoever controls "
                 "the system can set them, so read them together")
    return [finding]
