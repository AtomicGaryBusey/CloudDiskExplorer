"""Linux packages: what is installed, and when each was installed, upgraded or removed.

- Debian and Ubuntu: /var/lib/dpkg/status (each package's stanza: Package, Status, Version, Architecture) and
  the changes in /var/lib/dpkg/updates an interrupted dpkg left, what is installed now; /var/log/dpkg.log and its rotated copies (a line per action: "2016-05-04 17:44:59 install
  eggdrop:i386 <none> 1.6.19-1.2ubuntu7", in the system's local time); /var/log/apt/history.log and its rotated copies
  (a block per apt run: Start-Date, Commandline, Requested-By, then Install, Upgrade, Remove, Purge lists).
- Red Hat and its kind: /var/lib/rpm/rpmdb.sqlite (RHEL 9, Fedora 33 on): each package's header, read for its name,
  version, release, architecture and install time. The older Berkeley DB Packages file is not read.

Local times are converted with the volume's zone (timezone.unix), as text-logs does.
"""

from __future__ import annotations

import gzip
import io
import re
import struct

from . import bounded
from . import seeking

MAX_LOG = 256 << 20
MAX_ROWS = 2_000_000
UPDATES = "/var/lib/dpkg/updates"
MAX_UPDATES = 2000              # dpkg merges its journal after 250 files
MAX_UPDATE = 1 << 20            # one package's stanza
MAX_UPDATES_BYTES = 64 << 20    # all of them (a stanza is a few KiB, and dpkg leaves 250 at most)
MAX_HEADER_ENTRIES = 4096
# Tokens that cannot overlap (a package name holds no ":", spaces or brackets), so a line that does not match
# fails at once instead of backtracking; and no line longer than MAX_LINE is matched at all
MAX_LINE = 4096
MAX_APT_FIELD = 4 << 20         # characters of an apt history field read: a real one took 85,221
DPKG_LINE = re.compile(r"^(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d) (install|upgrade|remove|purge|disappear) ([^\s:]+)(?::([^\s:]+))? "
                       r"(\S+) (\S+)\s*$")
DPKG_FORM = re.compile(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d (?!(?:install|upgrade|remove|purge|disappear) )[a-z]")
APT_FIELD = re.compile(r"^(Start-Date|End-Date|Commandline|Requested-By|Error|Install|Upgrade|Remove|Purge|Downgrade|"
                       r"Reinstall|Disappeared): ?(.*)$")
APT_PACKAGE = re.compile(r"([^\s:(),]{1,256})(?::([^\s:(),]{1,64}))? \(([^)]{0,512})\)")   # one piece, anchored
# "Disappeared: a (1.0), b": a version only where apt still knew one
APT_GONE = re.compile(r"([^\s:(),]{1,256})(?::([^\s:(),]{1,64}))?(?: \(([^),]{0,512})\))?")


def decompress(data: bytes, name: str) -> bytes:
    if name.lower().endswith(".gz"):
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as fh:
            out = seeking.read_at_most(fh, MAX_LOG + 1)
        if len(out) > MAX_LOG:
            raise ValueError(f"more than {MAX_LOG} bytes uncompressed")
        return out
    return data[:MAX_LOG]


def _local(date: str, clock: str, zone, notes: set) -> tuple[int | None, str]:
    from .textlogs import _local_ns

    try:
        y, mo, d = (int(x) for x in date.split("-"))
        h, mi, s = (int(x) for x in clock.split(":"))
    except ValueError:
        return None, f"{date} {clock}"
    return _local_ns(y, mo, d, h, mi, s, 0, zone, notes)


def dpkg_stanzas(text: str):
    """Each stanza of dpkg's status file as {field name, lower case: value}, read as dpkg reads it: a field name in
    any case, the space after its colon optional, a stanza ended by an empty line (one holding a space continues the
    field). Lines end at a line feed and nowhere else: str.splitlines also ends one at a form feed or U+2028, so a
    Maintainer holding one could give the package another Status."""
    fields: dict = {}
    for line in text.split("\n"):
        if line in ("", "\r"):
            if fields:
                yield fields
            fields = {}
        elif line[0] not in " \t":
            key, colon, value = line.partition(":")
            if colon:
                fields.setdefault(key.lower(), value.strip(" \t\r\f\v"))
    if fields:
        yield fields


def dpkg_status(text: str):
    """(package, architecture, version, status) of each stanza of dpkg's status file."""
    for fields in dpkg_stanzas(text):
        if fields.get("package"):
            status = fields.get("status")
            yield (fields["package"], fields.get("architecture"), fields.get("version"),
                   " ".join(status.split()) if status is not None else None)


def dpkg_updates(volume, disk, index, notes: list) -> list[tuple[str, str]]:
    """(path, text) of dpkg's journal, /var/lib/dpkg/updates, in its order. dpkg writes each change of a package
    there (a file of one stanza, named by a number) and merges them into status as it ends; interrupted, it leaves
    them, and dpkg and dpkg-query read them over status."""
    from . import files

    rows = sorted((row for row in index.children(UPDATES, include_deleted=False)
                   if row["kind"] == "file" and re.fullmatch("[0-9]{1,16}", row["name"])), key=lambda r: r["name"])
    if len(rows) > MAX_UPDATES:
        notes.append(f"{UPDATES}: {len(rows)} files; the first {MAX_UPDATES} read")
    found, held = [], 0
    for row in rows[:MAX_UPDATES]:
        try:
            if (row["size"] or 0) > MAX_UPDATE:
                raise ValueError(f"{row['size']} bytes, larger than {MAX_UPDATE}")
            held += row["size"] or 0
            if held > MAX_UPDATES_BYTES:
                notes.append(f"{UPDATES}: more than {MAX_UPDATES_BYTES} bytes in all: {row['path']} and later ones not "
                             f"read")
                break
            data = b"".join(files.stream(volume, disk, row))[:MAX_UPDATE]
            found.append((row["path"], data.decode("utf-8", "replace")))
        except Exception as exc:
            notes.append(f"{row['path']}: not read: {str(exc)[:200]}")
    return found


def dpkg_database(text: str, updates=()):
    """(package, architecture, version, status, journal file, what status said) of each package: status's stanzas,
    with those of dpkg_updates over them. A package's stanza replaces its earlier one, also one of another
    architecture unless both are Multi-Arch: same, the only ones dpkg installs side by side. The last two are None
    where the journal has nothing on it."""
    if not updates:
        yield from ((*fields, None, None) for fields in dpkg_status(text))
        return
    held: dict = {}             # package -> {architecture: (version, status, Multi-Arch, journal file, said)}

    def put(text, path):
        for fields in dpkg_stanzas(text):
            if not fields.get("package"):
                continue
            arches, arch = held.setdefault(fields["package"], {}), fields.get("architecture")
            same = (fields.get("multi-arch") or "").lower() == "same"
            before = None
            if path is not None:
                gone = [a for a, old in arches.items() if a == arch or not (same and old[2])]
                for a in gone:
                    version, status, _, earlier, said = arches.pop(a)
                    before = said if earlier else f"{status}, version {version}"
                before = before or "nothing of it"
            status = fields.get("status")
            arches[arch] = (fields.get("version"), " ".join(status.split()) if status is not None else None, same,
                            path, before)

    put(text, None)
    for path, update in updates:
        put(update, path)
    for package, arches in held.items():
        for arch, (version, status, _, path, before) in arches.items():
            yield package, arch, version, status, path, before


def is_installed(status: str | None) -> bool:
    """Whether a dpkg Status is of a package unpacked and configured: also one whose triggers have yet to run
    (triggers-pending), or that waits for another's (triggers-awaited), as `dpkg -l` lists both (it, iW)."""
    return (status or "").rpartition(" ")[2] in ("installed", "triggers-pending", "triggers-awaited")


def state_of(states: dict, arch: str | None) -> str | None:
    """The Status of one package's instance for `arch`, from its {architecture: Status}; None where it has none.
    Multi-Arch packages have one each (libc6:amd64 and libc6:i386). apt's history names an "all" package by the
    system's own architecture, and dpkg's old logs name none: for those, the one there is, an installed one first."""
    for key in (arch, "all", None):
        if key in states:
            return states[key]
    if arch in ("all", None):
        return next((s for s in states.values() if is_installed(s)), next(iter(states.values()), None))
    return None


def dpkg_log(text: str, zone, notes: set, told: list | None = None):
    """Each install, upgrade, removal, purge and disappearance (a package all of whose files another took over) in
    dpkg.log; the lines not in dpkg's form (cut short, damaged, too long) are counted in told."""
    unread = first = 0
    for number, line in enumerate(text.split("\n"), 1):
        found = DPKG_LINE.match(line) if len(line) <= MAX_LINE else None
        if not found:
            if line.strip() and not DPKG_FORM.match(line[:64]):
                unread += 1
                first = first or number
            continue
        date, clock, action, package, arch, old, new = found.groups()
        when, local = _local(date, clock, zone, notes)
        yield {"time": when, "time_local": local, "action": action, "package": package, "arch": arch,
               "version": None if new == "<none>" else new, "old_version": None if old == "<none>" else old}
    if unread and told is not None:
        told.append(f"{unread} line(s) not in dpkg's form, not read (the first is line {first})")


def _apt_runs(text: str):
    """The lines of each run in apt's history: apt puts an empty line before each Start-Date; where a crash left
    none, the Start-Date alone begins the next run, which took the earlier one's Requested-By."""
    run: list = []
    for line in text.split("\n"):
        if not line.strip() or line.startswith("Start-Date:"):
            if run:
                yield run
            run = []
        if line.strip():
            run.append(line)
    if run:
        yield run


def apt_history(text: str, zone, notes: set, told: list | None = None):
    """Each package of each apt run, with the run's start time, command line and who asked (Requested-By). A run apt
    ended with an Error says so on its rows; names not in apt's form are counted in told."""
    unread = 0
    for lines in _apt_runs(text):
        run, lists = {}, []
        for line in lines:
            found = APT_FIELD.match(line if len(line) <= MAX_APT_FIELD else line[:64])
            key = found.group(1) if found else None
            if len(line) > MAX_APT_FIELD:
                lists.append((key, None, len(line)))
            elif key in ("Start-Date", "End-Date", "Commandline", "Requested-By", "Error"):
                run[key] = found.group(2).strip()
            elif key:
                lists.append((key, found.group(2), len(line)))
        failed = f"apt ended this run with an error: {run['Error'][:200]}" if run.get("Error") else None
        when, local = _local(*(run["Start-Date"].split(None, 1) + [""])[:2], zone, notes) \
            if run.get("Start-Date") else (None, None)
        for key, value, length in lists:
            if value is None:
                # said, as a row of its own: it was skipped without a word, its packages missing from the listing (the
                # engineering review's D-433)
                yield {"time": None, "time_local": None, "action": "not read", "package": None, "arch": None,
                       "version": None, "old_version": None, "commandline": run.get("Commandline"),
                       "requested_by": run.get("Requested-By"),
                       "note": f"an apt history line of {length} characters" + (f" ({key}:)" if key else "")
                               + f", longer than the {MAX_APT_FIELD} read: the packages it names are not listed"}
                continue
            # "a:i386 (1.0), b:all (2.0, automatic)": split into pieces, each matched whole: no search across the field
            gone = key == "Disappeared"
            for piece in value.strip(", ").split(", " if gone else "), ") if value.strip() else ():
                found = APT_GONE.fullmatch(piece) if gone else \
                    APT_PACKAGE.fullmatch(piece if piece.endswith(")") else piece + ")")
                if not found:
                    unread += 1
                    continue
                package, arch, versions = found.groups()
                parts = [v.strip() for v in (versions or "").split(",")]
                automatic = "automatic" in parts
                parts = [v for v in parts if v and v != "automatic"]
                old, new = (parts + [None, None])[:2] if key in ("Upgrade", "Downgrade") else (None, parts[0] if parts
                                                                                             else None)
                yield {"time": when, "time_local": local, "action": key.lower(), "package": package, "arch": arch,
                       "version": new, "old_version": old, "commandline": run.get("Commandline"),
                       "requested_by": run.get("Requested-By"),
                       "note": "; ".join(filter(None, ["installed as a dependency (automatic)" if automatic else None,
                                                       failed])) or None}
    if unread and told is not None:
        told.append(f"{unread} package name(s) not in apt's form, not read")


def rpm_header(blob: bytes) -> dict:
    """NAME, VERSION, RELEASE, ARCH and INSTALLTIME of an rpm header blob (index count, data length, 16-byte index
    entries tag/type/offset/count, all big-endian, then the data)."""
    if len(blob) < 8:
        raise ValueError("an rpm header shorter than its counts")
    count, length = struct.unpack_from(">II", blob, 0)
    if count > MAX_HEADER_ENTRIES or 8 + 16 * count + length > len(blob):
        raise ValueError("an rpm header whose counts run past it")
    store = 8 + 16 * count
    wanted = {1000: "name", 1001: "version", 1002: "release", 1022: "arch", 1008: "installtime"}
    out = {}
    for i in range(count):
        tag, kind, offset, n = struct.unpack_from(">IIII", blob, 8 + 16 * i)
        if tag not in wanted or offset >= length:
            continue
        if kind == 6:                                   # STRING
            end = blob.find(b"\0", store + offset, store + length)
            out[wanted[tag]] = blob[store + offset:end if end >= 0 else store + length].decode("utf-8", "replace")
        elif kind == 4 and offset + 4 <= length:        # INT32
            out[wanted[tag]] = struct.unpack_from(">I", blob, store + offset)[0]
    return out


def rpm_sqlite(data: bytes, notes: list):
    """Each package in rpmdb.sqlite (its Packages table's header blobs), read without SQLite."""
    from . import sqlitecarve

    _, records = sqlitecarve.read(data, None, "rpmdb.sqlite", notes)
    for record in records:
        if record.table != "Packages" or record.state != "live":
            continue
        blob = next((v for v in record.values.values() if isinstance(v, bytes)), None)
        if blob is None:
            continue
        try:
            header = rpm_header(blob)
        except ValueError as exc:
            notes.append(f"a package header not read: {exc}")
            continue
        when = header.get("installtime")
        yield {"time": when * 1_000_000_000 if when else None,
               "time_local": None, "action": "installed now", "package": header.get("name"), "arch": header.get("arch"),
               "version": "-".join(filter(None, [header.get("version"), header.get("release")])) or None,
               "old_version": None, "note": "INSTALLTIME, from the package's header"}


def utc_text(ns: int | None) -> str | None:
    if ns is None:
        return None
    return bounded.utc_text(ns / 1e9)
