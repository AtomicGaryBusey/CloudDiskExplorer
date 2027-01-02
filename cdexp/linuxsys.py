"""A Linux root's system summary, for `cdexp system` (the MCP server's round r1212: "cdexp_system returns nothing
for Linux. The OS release and kernel had to be read by hand").

- the distribution: /etc/os-release (or /usr/lib/os-release), /etc/lsb-release, /etc/debian_version,
  /etc/redhat-release;
- the host name (/etc/hostname) and the zone (/etc/localtime and /etc/timezone, as `timezone` reads them);
- the kernels installed: /boot/vmlinuz-* and the folders of /lib/modules;
- each boot the kernel logged, with the kernel it ran: the "Linux version" line a boot writes at 0.000000 in
  /var/log/kern.log, syslog and messages, their rotated and .gz copies (a journald-only system keeps them in its
  journal, which `systemd-journal` reads: a note says so);
- dated clues to when the system was installed, each with what it is: /lost+found (made with the file system),
  /var/log/installer (Debian's and Ubuntu's installer), /etc/machine-id (written at the first boot), and
  /root/anaconda-ks.cfg (Red Hat's installer). Each is a file's own time, which whoever controls the system can set.

Every file is read from the volume, capped; nothing on the volume is trusted to be what it says.
"""

from __future__ import annotations

import datetime
import re

from . import files, unixtext

MAX_ETC_FILE = 1 << 20          # os-release, lsb-release, hostname and the like: larger is not read
MAX_LOG = 64 << 20              # a kernel log, decompressed: larger is not read
MAX_BOOTS = 2000                # boots listed; past it they are counted, not kept
MAX_LOG_FILES = 64              # kernel logs read, in name order (kern.log, kern.log.1, ...): the rest named in a note
MAX_LOG_TOTAL = 512 << 20       # bytes of kernel logs read in all (the commit security review of 5b293432)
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


def _followed(index, row, hops: int = 8):
    """`row`, or where its symlink leads within the volume (a relative link from its own folder), up to `hops` links:
    Fedora's, CentOS's and Rocky's /etc/redhat-release is a link to fedora-release and the like, and was not read; and
    /etc/os-release was taken to lead to /usr/lib/os-release whatever it named (the engineering review's D-429)."""
    from . import linkpath

    if row is None or row["kind"] != "symlink":
        return row
    # a component at a time, as the kernel resolves it (our commit security review of 91f5ef73)
    path, _why = linkpath.resolve(lambda p: _row(index, p), row["path"], hops)
    return _row(index, path) if path is not None else None


def _text(volume, disk, row, cap: int, notes: list, read: list | None = None) -> str | None:
    """The file's text, at most cap bytes (a .gz's unpacked); read, when given, gets the bytes read added to it."""
    data = _bytes(volume, disk, row, cap, notes, read)
    return None if data is None else unixtext.text(data)


def _bytes(volume, disk, row, cap: int, notes: list, read: list | None = None) -> bytes | None:
    """The file's bytes, at most cap (a .gz's unpacked); read, when given, gets the bytes read added to it."""
    if row is None or row["kind"] != "file":
        return None
    if (row["size"] or 0) > cap:
        notes.append(f"{row['path']}: {row['size']} bytes, larger than {cap}; not read")
        return None
    try:
        data = b"".join(files.stream(volume, disk, row))
        if row["name"].endswith(".gz"):     # decompressed to the cap and no further: a small .gz can unpack to GBs
            import gzip
            import io

            from . import seeking
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as fh:
                data = seeking.read_at_most(fh, cap + 1)
            if len(data) > cap:
                notes.append(f"{row['path']}: more than {cap} bytes uncompressed; not read")
                return None
        if read is not None:
            read[0] += len(data)            # bytes, before decoding: what the caps are in
        return data
    except Exception as exc:     # a damaged or crafted file: one note, not a failure
        notes.append(f"{row['path']}: not read: {str(exc)[:200]}")
        return None


def key_values(text: str | None) -> dict:
    """KEY=value lines (os-release, lsb-release), quotes taken off."""
    found = {}
    for line in unixtext.lines(text or "")[:1000]:
        key, sep, value = line.partition("=")
        key = key.strip()
        if sep and re.fullmatch(r"[A-Z_][A-Z0-9_]{0,63}", key):
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            found.setdefault(key, value[:500])
    return found


def boots(text: str, source: str, room: int = MAX_BOOTS) -> tuple[list[dict], int]:
    """The boots of one log, at most room of them kept, and how many it has in all."""
    found, count = [], 0
    for line in unixtext.lines(text):
        if len(line) > MAX_LINE or "Linux version" not in line:
            continue
        match = BOOT.match(line)
        if match:
            count += 1
            if len(found) < room:
                found.append({"logged": match["when"], "host": match["host"], "kernel": match["kernel"],
                              "log": source})
    return found, count


MONTHS = {m: n for n, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov",
                                      "Dec"), 1)}


EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)


def _utc(ns) -> datetime.datetime | None:
    """A time in nanoseconds as a UTC datetime, or None where there is none or it is out of datetime's range: a
    crafted inode's time, without the platform's gmtime (Windows refuses times before 1970), never stops the summary
    (our commit security review of ab8ce8bf)."""
    if ns is None:
        return None
    try:
        return EPOCH + datetime.timedelta(microseconds=int(ns) // 1000)
    except (OverflowError, ValueError, TypeError):
        return None


def boot_year(logged: str | None, mtime_ns) -> tuple[int | None, str | None]:
    """A boot line's year and where it comes from: in the line (rsyslog's ISO form); else syslog's "May  4 17:40:01",
    which has none, in the year of the log file's last write, or the year before where the line's month and day
    fall after that write's (a log rotated weekly holds less than a year); dmesg's lines have no time at all (the
    MCP server's round r1217: boots without a year)."""
    if not logged:
        return None, None
    if logged[:4].isdigit():
        return int(logged[:4]), "in the line"
    written = _utc(mtime_ns)
    if written is None:
        return None, None
    month, day = MONTHS.get(logged[:3]), int(logged[4:6])
    if month is None:
        return None, None
    year = written.year - ((month, day) > (written.month, written.day))
    return year, "the log file's last write (UTC), the year before where the line's day falls after it"


def _wtmp_boots(volume, disk, index, finding: dict, notes: list) -> None:
    """wtmp's boot records (BOOT_TIME, which `last` shows as "reboot"), added to the boots: a boot the kernel logs no
    longer hold was missing, as the OSDFCon web server's of 2019 (the MCP server's round r1217). Their time is UTC
    and has its year; wtmp's host field holds the kernel's release. A boot in wtmp and in a rotated wtmp.1 is one row,
    with the other in also_in."""
    from . import linuxlogs

    added, seen = 0, {}
    rows = [row for row in index.db.execute("SELECT * FROM entries WHERE deleted = 0 AND kind = 'file' AND "
                                            "parent_path = '/var/log' ORDER BY path")
            if row["name"].lower().startswith("wtmp")]
    # the kernel logs' limits: files, bytes in all, and each path once in also_in, so many wtmp* files, or one
    # repeating a record, cannot grow it without end (our commit security review of 8923f8fd)
    read_bytes, skipped = [0], []
    for number, row in enumerate(rows):
        if number >= MAX_LOG_FILES or read_bytes[0] >= MAX_LOG_TOTAL:
            skipped.append(row["path"])
            continue
        data = _bytes(volume, disk, row, min(linuxlogs.MAX_LOGIN_FILE, MAX_LOG_TOTAL - read_bytes[0]), notes,
                      read_bytes)
        if not data:
            continue
        for rec in linuxlogs.read_utmp(data, []):
            if rec.type != "BOOT_TIME" or rec.time_ns is None:
                continue
            if rec.time_ns in seen:
                if row["path"] not in seen[rec.time_ns]["also_in"] and row["path"] != seen[rec.time_ns]["log"]:
                    seen[rec.time_ns]["also_in"].append(row["path"])
                continue
            if len(finding["boots"]) >= MAX_BOOTS:
                finding["boots_count"] += 1
                continue
            when = _utc(rec.time_ns)
            if when is None:
                continue
            boot = {"logged": when.strftime("%Y-%m-%dT%H:%M:%SZ"), "host": None, "kernel": rec.host,
                    "log": row["path"], "year": when.year, "year_from": "in the record (wtmp's times are UTC)",
                    "also_in": []}
            seen[rec.time_ns] = boot
            finding["boots"].append(boot)
            finding["boots_count"] += 1
            added += 1
    if skipped:
        notes.append(f"{len(skipped)} wtmp file(s) not read (at most {MAX_LOG_FILES} files and {MAX_LOG_TOTAL} bytes "
                     f"in all): " + ", ".join(skipped[:20]) + (" ..." if len(skipped) > 20 else ""))
    if added:
        notes.append(f"boots: {added} from wtmp's boot records (UTC, kernel from the record's host field); a boot in "
                     f"the kernel logs too is listed from each, as syslog's local time without a zone cannot be "
                     f"matched to wtmp's UTC with certainty")


def find_system(volume, disk, index) -> list[dict]:
    """[] where the volume is not a Linux root (no os-release, lsb-release or the like), else one finding."""
    notes: list = []
    release_row = _row(index, "/etc/os-release") or _row(index, "/usr/lib/os-release")
    lsb_row = _row(index, "/etc/lsb-release")
    debian_row, redhat_row = _row(index, "/etc/debian_version"), _row(index, "/etc/redhat-release")
    if not any(r is not None and r["kind"] in ("file", "symlink") for r in (release_row, lsb_row, debian_row,
                                                                             redhat_row)):
        return []
    # a link followed where it leads (Debian: /etc/os-release -> ../usr/lib/os-release; Fedora's redhat-release ->
    # fedora-release); one leading nowhere on the volume, as before, to /usr/lib/os-release
    release_row = _followed(index, release_row) or _row(index, "/usr/lib/os-release")
    lsb_row, debian_row, redhat_row = (_followed(index, r) for r in (lsb_row, debian_row, redhat_row))
    release = key_values(_text(volume, disk, release_row, MAX_ETC_FILE, notes))
    lsb = key_values(_text(volume, disk, lsb_row, MAX_ETC_FILE, notes))
    first = (lambda row: (unixtext.lines((_text(volume, disk, row, MAX_ETC_FILE, notes) or "").strip()) or [None])[0])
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
    found_boots, count, journal = [], 0, _row(index, "/var/log/journal")
    logs = [row for row in index.db.execute("SELECT * FROM entries WHERE deleted = 0 AND kind = 'file' AND "
                                            "parent_path = '/var/log' ORDER BY path") if LOGS.match(row["name"])]
    read_bytes, skipped, seen_boots = [0], [], {}
    for number, row in enumerate(logs):
        if number >= MAX_LOG_FILES or len(found_boots) >= MAX_BOOTS or read_bytes[0] >= MAX_LOG_TOTAL:
            skipped.append(row["path"])
            continue
        # the total in bytes read, a .gz's unpacked: counted before decoding, where a character can be four bytes
        # (the commit security review of bc22161e)
        text = _text(volume, disk, row, min(MAX_LOG, MAX_LOG_TOTAL - read_bytes[0]), notes, read_bytes)
        if text:
            kept, in_all = boots(text, row["path"], MAX_BOOTS - len(found_boots))
            count += in_all
            for boot in kept:
                boot["year"], boot["year_from"] = boot_year(boot["logged"], row["mtime"])
                # rsyslog writes a kernel line to kern.log and to syslog (and messages) alike: one boot, listed once
                # with the other logs that have it (the MCP server's round r1217); dmesg's has no time to match by
                key = (boot["logged"], boot["year"], boot["host"], boot["kernel"]) if boot["logged"] else None
                if key is not None and key in seen_boots:
                    seen_boots[key]["also_in"].append(row["path"])
                    count -= 1
                    continue
                boot["also_in"] = []
                if key is not None:
                    seen_boots[key] = boot
                found_boots.append(boot)
    if skipped:
        notes.append(f"{len(skipped)} kernel log(s) not read (at most {MAX_LOG_FILES} files and {MAX_LOG_TOTAL} "
                     f"bytes in all, or {MAX_BOOTS} boots already found): " + ", ".join(skipped[:20])
                     + (" ..." if len(skipped) > 20 else ""))
    finding["boots_count"] = count
    finding["boots"] = found_boots
    if count > len(found_boots):
        notes.append(f"{count} boots logged in the logs read: the first {len(found_boots)} listed")
    if found_boots:
        notes.append("boots: the \"Linux version\" line each boot's kernel writes at 0.000000, as the logs have it: "
                     "syslog's time is the system's local clock without a year; `year` is the log file's last write's "
                     "(the year before where the day falls after it), and `year_from` says so. A boot in kern.log and "
                     "in syslog is one row, the other logs in `also_in`")
    else:
        notes.append("boots: no \"Linux version\" line in /var/log's kern.log, syslog, messages or dmesg"
                     + (" (a journald system keeps them in /var/log/journal: `cdexp systemd-journal` lists it)" if journal is not None
                        else ""))
    _wtmp_boots(volume, disk, index, finding, notes)
    for path, what in CLUES:
        row = _row(index, path)
        if row is not None:
            finding["install_clues"].append({"path": path, "what": what, "created": row["btime"],
                                             "modified": row["mtime"]})
    notes.append("install_clues: each file's own times (created where the file system keeps it); whoever controls "
                 "the system can set them, so read them together")
    return [finding]
