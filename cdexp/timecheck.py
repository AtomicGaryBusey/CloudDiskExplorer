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
   was logged. They did for every such record on three clean volumes (479 in all); a difference means
   the record was written outside NTFS. Only recently changed files are covered: the log is circular.

The checks read about as much as building the index again (the $I30 index buffers of every directory,
the 64 MiB $LogFile, and the allocated part of $J), so they run only when asked for. Every structure read
here comes from the evidence: lengths are bounds-checked and malformed data is skipped, never trusted.
Baselines: docs/findings/ntfs-timestamps-on-real-systems.md.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from .mftfast import filetime_ns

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
_LFS_CLIENT = struct.Struct("<QQQIHHIIH")      # LFS_RECORD_HEADER (0x30 bytes, flags at 0x28)
_NTFS_LOG = struct.Struct("<HHHHHHHHHHHHQ")    # NTFS_LOG_RECORD_HEADER (0x20 bytes)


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
    times = {row["ref"]: (row["btime"], row["mtime"]) for row in index_db.execute(
        "SELECT ref, btime, mtime FROM entries WHERE deleted = 0 AND ref IS NOT NULL")}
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


# -- 2. $UsnJrnl -----------------------------------------------------------------------------------

def journal_id(volume) -> int | None:
    """The change journal's ID (from $Extend/$UsnJrnl:$Max); a new ID means the journal was recreated."""
    try:
        raw = volume.fs.mft.get("$Extend/$UsnJrnl").open("$Max").read(32)
    except Exception:
        return None
    return struct.unpack_from("<Q", raw, 16)[0] if len(raw) >= 24 else None


def read_usn(volume, disk, log, limit: int = 4 << 30):
    """Yield (file ref, parent ref, timestamp ns, reason, name, usn) from $Extend/$UsnJrnl:$J (version 2)."""
    fs = volume.fs
    record = fs.mft.get("$Extend/$UsnJrnl")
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


def check_usn(volume, disk, wanted: set[int] | None, paths: dict[int, str], log, records: list | None = None,
              window: str | None = None) -> Report:
    """Compare $SI.B of each file with the time of its FILE_CREATE record in the change journal.

    `records` replaces the live journal (for example, journals stitched from shadow copies, which must be
    continuous up to now: a gap could hide the record that explains a difference).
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
            records = list(read_usn(volume, disk, log))
        except Exception as exc:
            report.coverage = {"journal": f"not readable ({type(exc).__name__})"}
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
                f"and the journal has no BASIC_INFO_CHANGE record that would explain it (nor a name taken "
                f"over by tunneling): the time was changed without NTFS recording it"))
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

def _fixup(page: bytes) -> bytes | None:
    if len(page) < 8:
        return None
    buf = bytearray(page)
    usa_offset, usa_count = struct.unpack_from("<HH", buf, 4)
    if usa_offset + usa_count * 2 > len(buf):
        return None
    usn = buf[usa_offset : usa_offset + 2]
    for i in range(1, usa_count):
        end = i * 512
        if end > len(buf):
            break
        if buf[end - 2 : end] != usn:
            return None
        buf[end - 2 : end] = buf[usa_offset + 2 * i : usa_offset + 2 * i + 2]
    return bytes(buf)


def read_logfile(data: bytes) -> dict[int, bytes]:
    """Client records of an NTFS $LogFile, by LSN: {lsn: NTFS log record (header and data)}.

    Reads the restart area for the page sizes and the LSN layout, then every RCRD page. A record is
    accepted only where its LSN maps back to its own file offset; records that span pages are joined.
    """
    restart = _fixup(data[:4096]) if data[:4] == b"RSTR" else None
    if restart is None:
        raise ValueError("no LFS restart page")
    system_page, log_page, ra_offset = struct.unpack_from("<IIH", restart, 0x10)
    if log_page not in (4096, 8192, 16384, 65536) or system_page not in (4096, 8192, 16384, 65536):
        raise ValueError("unexpected LFS page sizes")
    ra = restart[ra_offset:]
    # LFS_RESTART_AREA: CurrentLsn (8), LogClients, ClientFreeList, ClientInUseList, Flags (2 each),
    # SeqNumberBits (4) at 0x10, ..., RecordHeaderLength (2) at 0x24, LogPageDataOffset (2) at 0x26.
    seq_bits = struct.unpack_from("<I", ra, 0x10)[0]
    data_offset = struct.unpack_from("<H", ra, 0x26)[0]
    if not 8 < seq_bits < 64 or not 0x28 <= data_offset < log_page:
        raise ValueError("unexpected LFS restart area")

    def offset_of(lsn: int) -> int:
        return ((lsn << seq_bits) & 0xFFFFFFFFFFFFFFFF) >> (seq_bits - 3)

    pages = {}
    for off in range(2 * system_page, len(data) - log_page + 1, log_page):
        if data[off : off + 4] == b"RCRD":
            page = _fixup(data[off : off + log_page])
            if page is not None:
                pages[off] = page
    first_page = min(pages) if pages else 0
    records: dict[int, bytes] = {}
    for off, page in pages.items():
        pos = data_offset
        while pos + _LFS_CLIENT.size <= log_page:
            lsn, _prev, _undo, length, _seq, _client, rtype, _tid, flags = _LFS_CLIENT.unpack_from(page, pos)
            if lsn == 0 or rtype not in (1, 2) or offset_of(lsn) != off + pos or length > 1 << 20:
                break
            body = page[pos + 0x30 : pos + 0x30 + length]
            current = off
            while len(body) < length:  # the record continues on the following pages
                current += log_page
                if current + log_page > len(data):
                    current = first_page
                following = pages.get(current)
                if following is None or current == off:
                    break
                body += following[data_offset : data_offset + length - len(body)]
            if rtype == 1 and len(body) == length and length >= _NTFS_LOG.size:
                records[lsn] = body
            if flags & 1:
                break  # this record runs to the end of the page
            pos += (0x30 + length + 7) & ~7
    return records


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
                  continuous_from: int | None = None, journal_from: int | None = None) -> Report:
    """Compare $SI.B of each file created within the log's reach with the logged creation image.

    `records` replaces the live log (logs stitched from shadow copies). Images older than
    `continuous_from` (the LSN from which the stitched log has no gap) are used only when the change
    journal reaches back past the file's creation (`journal_from`, ns): a creation time changes only
    through the API or tunneling, which the journal records, or through a direct write.
    """
    """Compare each MFT record whose last logged change wrote its $SI times with what was logged."""
    fs = volume.fs
    report = Report()
    logfile = fs.mft.get("$LogFile")
    if volume.is_contiguous:
        runs = logfile.dataruns()
        ranges = [(volume.offset + lcn * fs.cluster_size, count * fs.cluster_size) for lcn, count in runs
                  if lcn is not None]
        log(f"prefetching $LogFile ({sum(length for _, length in ranges) / 2**20:.0f} MiB)")
        disk.prefetch_ranges(ranges)
    if records is None:
        try:
            records = read_logfile(logfile.open().read())
        except Exception as exc:
            report.coverage = {"log": f"not readable ({type(exc).__name__}: {exc})"}
            return report
    # Logged operations that change an MFT record, by segment, in LSN order.
    events: dict[int, list[tuple[int, int, int, int, bytes]]] = {}
    for lsn, body in records.items():
        (redo, _undo, redo_off, redo_len, _uo, _ul, _attr, _lcns, rec_off, attr_off, cluster_index, _,
         vcn) = _NTFS_LOG.unpack_from(body, 0)
        if redo not in MFT_RECORD_OPS or redo_off + redo_len > len(body):
            continue
        segment, within = divmod(vcn * fs.cluster_size + cluster_index * 512, fs._record_size)
        if within:
            continue
        events.setdefault(segment, []).append((lsn, redo, rec_off, rec_off + attr_off,
                                               body[redo_off : redo_off + redo_len]))
    verifiable = 0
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
        if continuous_from is not None and source < continuous_from:
            # From an older copy of the log, across a gap: only usable if the journal covers since then.
            logged_ns = filetime_ns(struct.unpack("<Q", bytes(created))[0])
            if journal_from is None or logged_ns is None or journal_from > logged_ns:
                continue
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
            report.findings.append(Finding(
                "logfile", segment, paths.get(segment, f"@{segment}"),
                f"$SI created {_fmt(actual)}, but NTFS last logged it as {_fmt(expected)} (LSN {source}) and "
                f"logged no later change to it: the MFT record was written outside NTFS"))
    report.coverage = {"log records": len(records), "files whose creation the log still holds": verifiable}
    return report
