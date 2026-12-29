"""Cross-check NTFS timestamps against three independent records (`cdexp check-times`).

Timestamp forgery through the Windows API (SetFileTime, NtSetInformationFile) changes $STANDARD_INFORMATION
($SI) the way NTFS itself does, so NTFS keeps its other records consistent. A tool that writes the MFT
directly (SetMace, a hex editor, a driver) changes the bytes and nothing else. Three records give it away:

1. **The parent directory's $I30 index entry.** Each entry holds a copy of the file's times, and NTFS
   mirrors $SI into it: on clean Windows Server 2019 and 2022 volumes the entry's created time equals
   $SI.B for every entry except eight NTFS system files (250,143 entries checked). A different created
   time means $SI changed without NTFS knowing.
2. **The $UsnJrnl:$J change journal.** A FILE_CREATE record carries the real creation time. $SI.B later
   than it never happens on clean volumes. $SI.B earlier is normal only when the time was set through
   the API (the journal then has a BASIC_INFO_CHANGE record for the file) or by file-name tunneling (a
   file took a name that left the same directory within 15 seconds, and NTFS gave it the old creation
   time); anything else is flagged (one file, a rewritten license tag, on a clean Server 2022 volume).
3. **The $LogFile transaction log.** Every MFT record header holds the LSN of the last logged change to
   it. When that change was a write of the record's $SI times, the bytes in the record must equal what
   was logged. They did for every such file on three clean Server volumes (75, 1,614 and 1,513, measured
   again on 2026-10-16 with cdexp/logfile.py's reader); a difference means
   the record was written outside NTFS. Only recently changed files are covered: the log is circular.

The checks read about as much as building the index again (the $I30 index buffers of every directory,
the 64 MiB $LogFile, and the allocated part of $J), so they run only when asked for. Every structure read
here comes from the evidence: lengths are bounds-checked and malformed data is skipped, never trusted.
Baselines: docs/findings/ntfs-timestamps-on-real-systems.md.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from . import journal, neverread
from .logfile import NOT_READ, NTFS_LOG_HEADER, prefetch, read_logfile
from .mftfast import filetime_ns
from .unread import failed_because

SECOND_NS = 1_000_000_000
# The FILE_CREATE journal record can be written a moment after the file was created (1.5 s seen on a
# clean Server 2016). Forgery moves times by far more, so earlier-than-create needs a margin.
USN_EARLY_MARGIN_NS = 60 * SECOND_NS
TUNNEL_NS = 15 * SECOND_NS          # NTFS file-name tunneling window
METAFILES = 24                      # MFT records 0-23 are NTFS system files

USN_FILE_CREATE, USN_FILE_DELETE = 0x100, 0x200
USN_RENAME_OLD, USN_RENAME_NEW, USN_BASIC_INFO = 0x1000, 0x2000, 0x8000
_USN_V2 = struct.Struct("<IHHQQQQIIIIHH")
_FILE_NAME = struct.Struct("<QQQQQQQIIBB")

LFS_INIT_RECORD = 2                 # NTFS log operation InitializeFileRecordSegment (a new record's image)
LFS_UPDATE_RESIDENT = 7             # NTFS log operation UpdateResidentValue
# NTFS log operations whose target is an MFT record: InitializeFileRecordSegment, DeallocateFileRecordSegment,
# WriteEndOfFileRecordSegment, CreateAttribute, DeleteAttribute, UpdateResidentValue, UpdateMappingPairs,
# SetNewAttributeSizes.
MFT_RECORD_OPS = {2, 3, 4, 5, 6, 7, 9, 11}


@dataclass
class Finding:
    check: str            # "i30", "usn" or "logfile"
    ref: int              # MFT segment
    path: str
    detail: str
    severity: str = "inconsistent"   # "inconsistent" or "note"


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    coverage: dict = field(default_factory=dict)
    api_changed: set = field(default_factory=set)  # (segment, sequence) with BASIC_INFO_CHANGE journal records
    notes: list = field(default_factory=list)       # what was not read, for the command's notes
    journal_since: int | None = None                # the oldest time in the change journal (ns); None: it has no record
    journal_partly: bool = False                    # the change journal lies partly on sectors nobody read
    log_damage: dict | None = None                  # logfile.Log.damage
    tunneled: set = field(default_factory=set)     # (segment, sequence) that took a name freed within 15 s


def _seg(ref: int) -> int:
    return ref & 0xFFFFFFFFFFFF


def _fmt(ns: int | None) -> str:
    from .cli import _time_full

    return _time_full(ns)


# -- 1. $I30 ---------------------------------------------------------------------------------------

def check_i30(volume, disk, index_db, directories: list[int], paths: dict[int, str], log) -> Report:
    """Compare each $I30 entry's created and modified times with the file's $SI times (from the index)."""
    from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE
    from dissect.ntfs.util import segment_reference

    fs = volume.fs
    report = Report()
    if volume.is_contiguous:
        ranges = []
        for seg in directories:
            try:
                runs = fs.mft.get(seg).dataruns("$I30", ATTRIBUTE_TYPE_CODE.INDEX_ALLOCATION)
            except Exception:
                continue
            ranges += [(volume.offset + lcn * fs.cluster_size, count * fs.cluster_size)
                       for lcn, count in runs if lcn is not None]
        if ranges:
            log(f"prefetching the $I30 indexes of {len(directories)} directories "
                f"({sum(length for _, length in ranges) / 2**20:.0f} MiB)")
            disk.prefetch_ranges(ranges)
    # with `exact`, so that a time past 2262 (or before 1677) is compared as recorded, not rounded: rounded, it never
    # matched its $I30 entry, and NTFS's own write read as one made outside NTFS
    times = {row["ref"]: (row["btime"], row["mtime"]) for row in index_db.execute(
        "SELECT ref, btime, mtime, exact FROM entries WHERE deleted = 0 AND ref IS NOT NULL")}
    entries = skipped = 0
    for seg in directories:
        try:
            items = list(fs.mft.get(seg).index("$I30").entries())
        except Exception:
            skipped += 1
            continue
        for entry in items:
            if entry.is_end:
                continue
            key = bytes(entry.key)
            if len(key) < _FILE_NAME.size:
                continue
            target = segment_reference(entry.header.FileReference)
            if target < METAFILES or target not in times:
                continue
            _, b, m, _c, _a, *_ = _FILE_NAME.unpack_from(key)
            idx_b, idx_m = filetime_ns(b), filetime_ns(m)
            si_b, si_m = (int(t) if t is not None else None for t in times[target])
            entries += 1
            name = key[66 : 66 + key[64] * 2].decode("utf-16-le", "replace")
            if idx_b != si_b:
                report.findings.append(Finding(
                    "i30", target, paths.get(target, f"@{target}"),
                    f"$SI created {_fmt(si_b)}, but the entry {name!r} in its directory's $I30 index still "
                    f"says {_fmt(idx_b)}. NTFS updates both together, so $SI was changed outside NTFS "
                    f"(a direct MFT write such as SetMace)"))
            elif si_m is not None and idx_m is not None and idx_m - si_m > USN_EARLY_MARGIN_NS:
                # NTFS can write $SI a moment after the index entry (1-33 s seen on clean volumes).
                report.findings.append(Finding(
                    "i30", target, paths.get(target, f"@{target}"),
                    f"$SI modified {_fmt(si_m)} is earlier than the $I30 index entry's {_fmt(idx_m)}: "
                    f"the modified time moved back without NTFS updating the index", "note"))
    report.coverage = {"directories": len(directories), "entries checked": entries,
                       "unreadable directories": skipped}
    return report


# -- the records alone --------------------------------------------------------------------------------

def check_records(index_db, wanted: set | None, paths: dict[int, str]) -> Report:
    """What the MFT records show without any log: files whose eight $SI and $FILE_NAME times are all at whole
    seconds. NTFS takes $FILE_NAME's times from the clock (100 ns) when it creates or renames a file, so all eight
    whole is a record written directly (SetMace-style tools set both), or a file extracted with whole-second times
    and then renamed or moved, which copies $SI to $FILE_NAME. None of 80,101 files on a Windows 7 system volume
    (the Data Leakage PC). Times before the volume's own creation are not looked for: there, 78,559 of them were,
    as Windows setup and copies keep files' times (docs/research-log.md 79)."""
    from .timestamps import precision

    report = Report()
    checked = 0
    keys = ("btime", "mtime", "ctime", "atime", "fn_btime", "fn_mtime", "fn_ctime", "fn_atime")
    for row in index_db.execute(f"SELECT ref, {', '.join(keys)}, exact FROM entries WHERE deleted = 0 AND "
                                f"kind = 'file' AND ref IS NOT NULL AND fn_btime IS NOT NULL"):   # exact: as above
        segment = _seg(row[0])
        if segment < METAFILES or wanted is not None and segment not in wanted and row[0] not in wanted:
            continue
        checked += 1
        times = [int(t) if t is not None else None for t in row[1:1 + len(keys)]]
        if None not in times and all(precision(t) == "whole second" for t in times):
            report.findings.append(Finding(
                "records", segment, paths.get(row[0], paths.get(segment, f"@{segment}")),
                f"all eight $SI and $FILE_NAME times are at whole seconds ($SI created {_fmt(times[0])}): NTFS "
                f"writes $FILE_NAME's from the clock, to 100 ns, so the record was written directly (SetMace-style), "
                f"or the file was extracted with whole-second times and then renamed or moved", "note"))
    report.coverage = {"files checked": checked, "all eight times at whole seconds": len(report.findings)}
    return report


def independent(reports: dict) -> bool:
    """Whether a log was left to compare the times with: change journal records, or $LogFile records that hold a
    file's creation."""
    usn, log = reports.get("usn"), reports.get("logfile")
    return bool(usn and usn.coverage.get("journal records")) or bool(
        log and log.coverage.get("files whose creation the log still holds"))


# -- 2. $UsnJrnl -----------------------------------------------------------------------------------

def journal_id(volume) -> int | None:
    """The change journal's ID (from $Extend/$UsnJrnl:$Max); a new ID means the journal was recreated."""
    try:
        raw = journal.record(volume.fs).open("$Max").read(32)
    except Exception:
        return None
    return struct.unpack_from("<Q", raw, 16)[0] if len(raw) >= 24 else None


def read_usn(volume, disk, log, limit: int = 4 << 30):
    """Yield (file ref, parent ref, timestamp ns, reason, name, usn) from $Extend/$UsnJrnl:$J (version 2)."""
    fs = volume.fs
    record = journal.record(fs)
    runs = record.dataruns("$J")
    if volume.is_contiguous:
        ranges = [(volume.offset + lcn * fs.cluster_size, count * fs.cluster_size) for lcn, count in runs
                  if lcn is not None]
        log(f"prefetching the USN journal ({sum(length for _, length in ranges) / 2**20:.0f} MiB)")
        disk.prefetch_ranges(ranges)
    fh = record.open("$J")
    position = read = 0
    for lcn, count in runs:
        size = count * fs.cluster_size
        if lcn is not None and read < limit:
            fh.seek(position)
            buf = fh.read(size)
            read += len(buf)
            yield from _usn_records(buf)
        position += size


def _usn_records(buf: bytes):
    off = 0
    while off + _USN_V2.size <= len(buf):
        length, major = struct.unpack_from("<IH", buf, off)
        if length == 0:
            off = (off // 4096 + 1) * 4096  # records never span a 4 KiB USN page
            continue
        if major != 2 or length < _USN_V2.size or off + length > len(buf):
            off += 8
            continue
        (_, _, _, fref, pref, usn, ts, reason, _src, _sec, _attrs, nlen, noff) = _USN_V2.unpack_from(buf, off)
        name = buf[off + noff : off + noff + nlen].decode("utf-16-le", "replace") if noff + nlen <= length else ""
        yield fref, pref, filetime_ns(ts), reason, name, usn
        off += (length + 7) & ~7


# of a finding that rests on what the change journal does not have, where nobody read all of it
CAN_BE_UNREAD = "one can be in the part on sectors nobody read, or"
NOT_SO_FAR = "it does not reach back to when the file was created"


def check_usn(volume, disk, wanted: set[int] | None, paths: dict[int, str], log, records: list | None = None,
              window: str | None = None, partly: bool = False) -> Report:
    """Compare $SI.B of each file with the time of its FILE_CREATE record in the change journal.

    `records` replaces the live journal (for example, journals stitched from shadow copies, which must be
    continuous up to now: a gap could hide the record that explains a difference). `partly`: some of those lay on
    sectors nobody read, which the live journal's own reading finds out.
    """
    fs = volume.fs
    report = Report()
    creates: dict[tuple[int, int], int] = {}
    basic: dict[tuple[int, int], list[int]] = {}
    taken: dict[tuple[int, int], list[tuple[int, str, int]]] = {}
    gone: dict[tuple[int, str], list[int]] = {}
    count, first, last = 0, None, None
    if records is None:
        try:
            records, gap = neverread.watched(volume, disk, lambda: list(read_usn(volume, disk, log)))
            partly = gap is not None
        except Exception as exc:
            report.coverage = {"journal": f"not readable ({type(exc).__name__})"}
            report.notes.append("no change journal was found, so nothing was compared with one"
                                if isinstance(exc, FileNotFoundError) else
                                f"the change journal was not read, so nothing was compared with it: {failed_because(exc)}")
            return report
    for fref, pref, ts, reason, name, _usn in records:
        if ts is None:
            continue
        count += 1
        first = ts if first is None else min(first, ts)
        last = ts if last is None else max(last, ts)
        key = (_seg(fref), fref >> 48)
        lowered = (_seg(pref), name.lower())
        if reason & USN_FILE_CREATE:
            creates.setdefault(key, ts)
        if reason & (USN_FILE_CREATE | USN_RENAME_NEW):
            taken.setdefault(key, []).append((*lowered, ts))
        if reason & (USN_FILE_DELETE | USN_RENAME_OLD):
            gone.setdefault(lowered, []).append(ts)
        if reason & USN_BASIC_INFO:
            basic.setdefault(key, []).append(ts)
    checked = 0
    for (seg, seq), created in creates.items():
        if seg < METAFILES or (wanted is not None and seg not in wanted):
            continue
        try:
            record = fs.mft.get(seg)
        except Exception:
            continue
        if not record.header.Flags & 1 or record.header.SequenceNumber != seq:
            continue  # deleted or reused since: the journal is about another file
        try:
            si_b = _si_created(record)
        except (struct.error, IndexError):
            continue
        if si_b is None:
            continue
        checked += 1
        path = paths.get(seg, f"@{seg}")
        if si_b > created + SECOND_NS:
            report.findings.append(Finding(
                "usn", seg, path,
                f"$SI created {_fmt(si_b)} is later than the journal's FILE_CREATE record ({_fmt(created)}): "
                f"a file cannot be created after it was created. Its time was set forward"))
        elif si_b < created - USN_EARLY_MARGIN_NS:
            if any(t >= created for t in basic.get((seg, seq), [])):
                continue  # set through the API, which the journal recorded (BASIC_INFO_CHANGE)
            tunneled = any(0 <= when - left <= TUNNEL_NS
                           for parent, name, when in taken.get((seg, seq), [])
                           for left in gone.get((parent, name), []))
            if tunneled:
                continue  # NTFS file-name tunneling restored an older creation time
            report.findings.append(Finding(
                "usn", seg, path,
                f"$SI created {_fmt(si_b)} is earlier than the journal's FILE_CREATE record ({_fmt(created)}), "
                f"and {'what was read of ' if partly else ''}the journal has no BASIC_INFO_CHANGE record that would "
                f"explain it (nor a name taken over by tunneling): {CAN_BE_UNREAD + ' ' if partly else ''}"
                f"the time was changed without NTFS recording it", "note" if partly else "inconsistent"))
    report.journal_partly, report.journal_since = partly, first
    report.api_changed = set(basic)
    report.tunneled = {key for key, names in taken.items()
                       if any(0 <= when - left <= TUNNEL_NS for parent, name, when in names
                              for left in gone.get((parent, name), []))}
    report.coverage = {"journal records": count, "files created in the journal window": checked,
                       "journal window": window or (f"{_fmt(first)} to {_fmt(last)}" if first else "empty")}
    return report


def _si_created(record) -> int | None:
    """$SI created time (ns) of a dissect MftRecord, read from the raw attribute value."""
    raw = bytes(record.data)
    offset = struct.unpack_from("<H", raw, 0x14)[0]
    while offset + 24 <= len(raw):
        attr_type, length = struct.unpack_from("<II", raw, offset)
        if attr_type == 0xFFFFFFFF or length < 24:
            return None
        if attr_type == 0x10 and raw[offset + 8] == 0:
            value = offset + struct.unpack_from("<H", raw, offset + 20)[0]
            return filetime_ns(struct.unpack_from("<Q", raw, value)[0]) if value + 8 <= len(raw) else None
        offset += length
    return None


# -- 3. $LogFile -----------------------------------------------------------------------------------

def _resident_si(raw: bytes) -> tuple[int, int] | None:
    """(attribute offset, value offset) of the resident $STANDARD_INFORMATION in an MFT record."""
    offset = struct.unpack_from("<H", raw, 0x14)[0]
    while offset + 24 <= len(raw):
        attr_type, length = struct.unpack_from("<II", raw, offset)
        if attr_type == 0xFFFFFFFF or length < 24:
            return None
        if attr_type == 0x10 and raw[offset + 8] == 0:
            value = offset + struct.unpack_from("<H", raw, offset + 20)[0]
            return (offset, value) if value + 32 <= len(raw) else None
        offset += length
    return None


def check_logfile(volume, disk, wanted: set[int] | None, paths: dict[int, str], log,
                  api_changed: set[tuple[int, int]] | None = None,
                  tunneled: set[tuple[int, int]] | None = None, records: dict[int, bytes] | None = None,
                  continuous_from: int | None = None, journal_from: int | None = None,
                  journal_partly: bool = False) -> Report:
    """Compare $SI.B of each file created within the log's reach with the logged creation image.

    A creation time changes only through the API or tunneling, which the change journal records (the log not always), or
    through a direct write: a difference shows the last only where the journal reaches back past the file's creation
    (`journal_from`, ns: Report.journal_since) and all of it was read (`journal_partly`: Report.journal_partly). `records`
    replaces the live log (logs stitched from shadow copies). Images older than `continuous_from` (the LSN from which
    the stitched log has no gap) are used only when the journal reaches back so far.
    """
    """Compare each MFT record whose last logged change wrote its $SI times with what was logged."""
    fs = volume.fs
    report = Report()
    logfile = fs.mft.get("$LogFile")
    prefetch(volume, disk, logfile, log)
    if records is None:
        try:
            records = read_logfile(logfile.open())
        except Exception as exc:
            report.coverage = {"log": f"not readable ({type(exc).__name__}: {exc})"}
            report.notes.append(f"the $LogFile was not read, so no creation time was compared with it: {failed_because(exc)}")
            report.log_damage = dict(NOT_READ)
            return report
    # Logged operations that change an MFT record, by segment, in LSN order.
    events: dict[int, list[tuple[int, int, int, int, bytes]]] = {}
    for lsn, body in records.items():
        (redo, _undo, redo_off, redo_len, _uo, _ul, _attr, _lcns, rec_off, attr_off, cluster_index, _,
         vcn) = NTFS_LOG_HEADER.unpack_from(body, 0)
        if redo not in MFT_RECORD_OPS or redo_off + redo_len > len(body):
            continue
        segment, within = divmod(vcn * fs.cluster_size + cluster_index * 512, fs._record_size)
        if within:
            continue
        events.setdefault(segment, []).append((lsn, redo, rec_off, rec_off + attr_off,
                                               body[redo_off : redo_off + redo_len]))
    verifiable = 0
    partly = getattr(records, "partly", "")
    newest = max(records, default=0)
    for segment, ops in sorted(events.items()):
        if segment < METAFILES or (wanted is not None and segment not in wanted):
            continue
        try:
            raw = bytes(fs.mft.get(segment).data)
        except Exception:
            continue
        record_lsn, sequence = struct.unpack_from("<QH", raw, 8)
        current = _resident_si(raw)
        if current is None:
            continue
        si_offset, value = current
        ops = sorted(op for op in ops if op[0] <= record_lsn)
        # The logged creation of this record's current instance (InitializeFileRecordSegment), with its
        # $STANDARD_INFORMATION and created time. Without it the log can't speak for this file.
        inits = [i for i, op in enumerate(ops) if op[1] == LFS_INIT_RECORD]
        if not inits:
            continue
        first = inits[-1]
        image = ops[first][4]
        if len(image) < 0x18 or image[:4] != b"FILE" or struct.unpack_from("<H", image, 0x10)[0] != sequence:
            continue  # the log only knows an earlier file that used this record
        logged = _resident_si(image)
        if logged is None or logged[0] != si_offset or logged[1] - logged[0] != value - si_offset:
            continue
        created = bytearray(image[logged[1] : logged[1] + 8])
        source = ops[first][0]
        logged_ns = filetime_ns(struct.unpack("<Q", bytes(created))[0])
        covered = journal_from is not None and logged_ns is not None and journal_from <= logged_ns
        if continuous_from is not None and source < continuous_from and not covered:
            continue        # from an older copy of the log, across a gap: only usable if the journal covers since then
        for lsn, redo, rec_off, off, payload in ops[first + 1 :]:
            if redo != LFS_UPDATE_RESIDENT or rec_off != si_offset:
                continue
            for b in range(max(off, value), min(off + len(payload), value + 8)):
                created[b - value] = payload[b - off]
                source = lsn
        verifiable += 1
        if raw[value : value + 8] != bytes(created) and (
                (segment, sequence) in (api_changed or set()) or (segment, sequence) in (tunneled or set())):
            # NTFS doesn't log every time change made through the API (installers backdate files this way),
            # nor the creation time that file-name tunneling restores; the change journal shows both
            # (BASIC_INFO_CHANGE, or the name leaving and coming back). A direct MFT write shows neither.
            continue
        if raw[value : value + 8] != bytes(created):
            expected = filetime_ns(struct.unpack("<Q", bytes(created))[0])
            actual = filetime_ns(struct.unpack_from("<Q", raw, value)[0])
            unsure = partly and records.later(source, record_lsn, newest)   # a later creation time can be in what is missing
            report.findings.append(Finding(
                "logfile", segment, paths.get(segment, f"@{segment}"),
                f"$SI created {_fmt(actual)}, but NTFS last logged it as {_fmt(expected)} (LSN {source}) and "
                + ("no later change to it is in what was read of the log: one can be in the rest, or the MFT record was written "
                   "outside NTFS" if unsure else
                   f"logged no later change to it, nor does what was read of the change journal have one: {CAN_BE_UNREAD} the "
                   "MFT record was written outside NTFS" if journal_partly and covered else
                   "logged no later change to it. The log does not have every change made through Windows' API. The change "
                   f"journal has, but {'no record of it was read' if journal_from is None else NOT_SO_FAR}: it was such a "
                   "change, or the MFT record was written outside NTFS" if not covered else
                   "logged no later change to it: the MFT record was written outside NTFS")
                + (f". The record names LSN {record_lsn} as its last change, and the log's newest record is {newest}"
                   if record_lsn > newest else ""),
                "note" if unsure or journal_partly or not covered else "inconsistent"))
    report.coverage = {"log records": len(records), "files whose creation the log still holds": verifiable}
    if partly:
        report.coverage["log"] = partly
        report.notes.append(f"the $LogFile was not read whole, so a changed creation time can be missing here: {partly}")
    report.log_damage = getattr(records, "damage", None)
    return report
