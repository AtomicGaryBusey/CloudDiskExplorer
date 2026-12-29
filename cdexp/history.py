"""`cdexp check-times --history`: older copies of the same volume as a wider lens on its timestamps.

A Volume Shadow Copy, or an older Azure snapshot of the same disk, preserves the volume as it was: its
MFT, its $UsnJrnl:$J change journal and its $LogFile. The live journal and log are circular and soon
forget old activity; their older copies remember it. This module

- gathers the copies: every shadow copy of the volume, and other sources the examiner names (accepted
  only if their NTFS volume serial number matches);
- stitches the journals by journal ID and USN (a USN is the record's offset in the journal, so it only
  grows) and the logs by LSN, and reports gaps and journal-ID changes (a recreated journal);
- compares each file's $SI created time in every older copy with today's: a creation time changes only
  through the API (which the journal records as BASIC_INFO_CHANGE) or through a direct MFT write.

Continuity matters. The journal and log checks excuse a difference when they see an API change or
tunneling, which they can only rule out where the records have no gap. So stitched records are used
from the newest gap onwards only, and older copies across a gap are reported, not relied on.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from . import neverread, timecheck
from .damaged import Gaps
from .logfile import NOT_READ, Records
from .mftfast import Corrupt, parse_mft
from .mftmirror import boot_sector
from .unread import failed_because

USN_PAGE = 4096


@dataclass
class Copy:
    label: str
    volume: object
    disk: object
    time: int | None          # when the copy was taken (ns): a shadow copy's creation time, else its newest journal record
    serial: int | None
    live: bool = False


@dataclass
class Journal:
    copy: Copy
    id: int | None
    records: list = field(default_factory=list)   # (fref, pref, ts, reason, name, usn)
    first: int | None = None                       # lowest USN
    end: int | None = None                         # the USN just past the newest record
    unread: str = ""                               # said where it lies on sectors nobody read (neverread.journal_said)


def volume_serial(volume) -> int | None:
    """The NTFS volume serial number (boot sector 0x48), the same in every copy of one volume."""
    try:
        boot = boot_sector(volume.fh)
    except Exception:
        return None
    return struct.unpack_from("<Q", boot, 0x48)[0] if boot[3:11] == b"NTFS    " else None


def gather(disk, label: str, keys: dict, others: list[tuple[str, object, str, dict]], log) -> list[Copy]:
    """The live volume, its shadow copies (oldest first), and `others` [(name, disk, volume label, keys)]."""
    from .disk import get_volume, shadow_copies

    live = get_volume(disk, label, keys)
    serial = volume_serial(live)
    copies = [Copy(label, live, disk, None, serial, live=True)]
    if "@vss" not in label:
        for index, created, _store in shadow_copies(live.fh):
            try:
                volume = get_volume(disk, f"{label}@vss{index}", keys)
            except Exception as exc:
                log(f"shadow copy {index}: not readable ({type(exc).__name__})")
                continue
            copies.append(Copy(f"{label}@vss{index}", volume, disk, created, volume_serial(volume)))
    for name, other_disk, other_label, other_keys in others:
        volume = get_volume(other_disk, other_label, other_keys)
        other_serial = volume_serial(volume)
        if serial is None or other_serial != serial:
            raise ValueError(f"{name}:{other_label} is not a copy of this volume (NTFS serial "
                             f"{other_serial or 0:016x}, expected {serial or 0:016x})")
        copies.append(Copy(f"{name}:{other_label}", volume, other_disk, None, other_serial))
    return copies


def read_journals(copies: list[Copy], log) -> list[Journal]:
    journals = []
    for copy in copies:
        journal = Journal(copy, timecheck.journal_id(copy.volume))
        if journal.id is None:
            journals.append(journal)
            continue
        try:
            journal.records, gap = neverread.watched(copy.volume, copy.disk,
                                                     lambda: list(timecheck.read_usn(copy.volume, copy.disk, log)))
            journal.unread = neverread.journal_said(gap, f"the change journal of {copy.label}")
        except Exception as exc:
            log(f"{copy.label}: journal not readable ({type(exc).__name__})")
        if journal.records:
            usns = [r[5] for r in journal.records]
            journal.first = min(usns)
            journal.end = max(usns) + 8  # at least past the newest record's start
            if copy.time is None:
                # none when every record's time is zero (a wiped or crafted journal): max() of nothing raised out of
                # check-times --history (the engineering review's D-431)
                copy.time = max((r[2] for r in journal.records if r[2] is not None), default=None)
        journals.append(journal)
    return journals


@dataclass
class Stitched:
    records: list                  # continuous up to now, oldest first, one per USN
    continuous_from: int | None    # USN from which there is no gap up to the live journal's newest record
    continuous_since: int | None   # the oldest record time in that continuous run (ns)
    gaps: list[tuple[int, int]]    # (last USN before, first USN after) of each gap
    id_changes: list[tuple[str, str]]  # (copy, later copy) whose journal IDs differ
    windows: list[str]
    partly: bool = False           # one of them lies on sectors nobody read: a record can be missing in the continuous run


def stitch_journals(journals: list[Journal]) -> Stitched:
    live = next(j for j in journals if j.copy.live)
    id_changes = []
    ordered = sorted(journals, key=lambda j: (j.copy.live, j.copy.time or 0))
    previous = None
    for journal in ordered:
        if journal.id is None:
            continue
        if previous is not None and previous.id != journal.id:
            id_changes.append((previous.copy.label, journal.copy.label))
        previous = journal
    same = [j for j in journals if j.id is not None and j.id == live.id and j.records]
    by_usn = {}
    for journal in same:
        for record in journal.records:
            by_usn.setdefault(record[5], record)
    # Merge the copies' USN ranges. Records never span a 4 KiB journal page, so a copy that starts at
    # most one page past the end of another continues it.
    spans = sorted((j.first, j.end) for j in same)
    merged: list[list[int]] = []
    for first, end in spans:
        if merged and first <= -(-merged[-1][1] // USN_PAGE) * USN_PAGE:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([first, end])
    gaps = [(a[1], b[0]) for a, b in zip(merged, merged[1:])]
    if not live.records or not merged:
        return Stitched([], None, None, gaps, id_changes, _windows(journals))
    newest = max(r[5] for r in live.records)
    start = next(first for first, end in merged if first <= newest <= end)
    records = [by_usn[u] for u in sorted(by_usn) if u >= start]
    since = min((r[2] for r in records if r[2] is not None), default=None)
    return Stitched(records, start, since, gaps, id_changes, _windows(journals), any(j.unread for j in same))


def _windows(journals: list[Journal]) -> list[str]:
    out = []
    for journal in journals:
        if journal.id is None:
            out.append(f"{journal.copy.label}: no journal")
        elif not journal.records:
            out.append(f"{journal.copy.label}: journal {journal.id:#x}, empty")
        else:
            times = [r[2] for r in journal.records if r[2] is not None]
            span = (f"{timecheck._fmt(min(times))} to {timecheck._fmt(max(times))}" if times else
                    "no record with a time (every one zero)")
            out.append(f"{journal.copy.label}: journal {journal.id:#x}, USN {journal.first}-{journal.end}, {span}")
    return out


def stitch_logs(copies: list[Copy], log) -> tuple[dict[int, bytes], int | None, list[str]]:
    """All logged records of all copies by LSN, the LSN from which they are continuous up to the live log,
    and a line per copy. Two copies of a log are continuous where their LSN ranges overlap."""
    logs = []
    merged = Records()
    missing: list[tuple[int, int]] = []
    damage: list[tuple[bool, dict]] = []
    for copy in copies:
        try:
            fs = copy.volume.fs
            logfile = fs.mft.get("$LogFile")
            timecheck.prefetch(copy.volume, copy.disk, logfile)
            records, gap = neverread.watched(copy.volume, copy.disk, lambda: timecheck.read_logfile(logfile.open()))
            if gap is not None and not copy.live:       # (the live one's: said by whoever asks for the check)
                merged.unread = (*merged.unread, neverread.journal_said(gap, f"the $LogFile of {copy.label}"))
        except Exception as exc:
            log(f"{copy.label}: $LogFile not readable ({type(exc).__name__})")
            merged.partly = "; ".join(filter(None, [merged.partly, f"{copy.label}: not read ({failed_because(exc)})"]))
            damage.append((copy.live, NOT_READ))
            continue
        if records.partly:
            merged.partly = "; ".join(filter(None, [merged.partly, f"{copy.label}: {records.partly}"]))
            damage.append((copy.live, records.damage))
        missing += records.missing.parts
        if records:
            logs.append((copy, records, min(records), max(records)))
        else:
            log(f"{copy.label}: $LogFile has no record that can be read")
    merged.missing = Gaps(missing)
    if damage:              # of all the copies together; the newest records and the reading itself: of the volume as it is now
        now = next((d for live, d in damage if live), None)
        merged.damage = {name: sum(d[name] or 0 for _, d in damage) for name in NOT_READ} | {
            name: bool(now and now[name]) for name in ("newest_missing", "not_read")}
    for copy, records, low, high in logs:
        merged.missing = merged.missing.without(Gaps([(low, high + 1)]).without(records.missing))    # what this copy has
        for lsn, body in records.items():
            merged.setdefault(lsn, body)
    lines = [f"{copy.label}: LSN {low}-{high} ({len(records)} records)" for copy, records, low, high in logs]
    live = next((entry for entry in logs if entry[0].live), None)
    if live is None:            # what happened since the newest copy is not known
        return merged, max(merged) + 1 if merged else None, lines
    start = live[2]
    changed = True
    while changed:  # extend back through every copy whose range reaches the current start
        changed = False
        for _, _, low, high in logs:
            if low < start <= high:
                start, changed = low, True
    return merged, start, lines


def check_history(copies: list[Copy], wanted: set[int] | None, paths: dict[int, str], api_changed: set,
                  continuous_since: int | None, log, partly: bool = False) -> timecheck.Report:
    """Compare each file's $SI created time in every older copy with the live volume's. `partly`: Stitched.partly."""
    report = timecheck.Report()
    live = next(c for c in copies if c.live)
    damaged: dict[str, int] = {}
    now = _created_times(live, damaged)
    compared = 0
    for copy in copies:
        if copy.live:
            continue
        log(f"comparing the MFT of {copy.label}")
        then = _created_times(copy, damaged)
        covered = continuous_since is not None and copy.time is not None and continuous_since <= copy.time
        for key, created in then.items():
            segment = key[0]
            if segment < timecheck.METAFILES or (wanted is not None and segment not in wanted) or key not in now:
                continue
            compared += 1
            if now[key] == created or key in api_changed:
                continue
            when = timecheck._fmt(copy.time) if copy.time else "then"
            if covered and partly:
                report.findings.append(timecheck.Finding(
                    "history", segment, paths.get(segment, f"@{segment}"),
                    f"$SI created is {timecheck._fmt(now[key])} now but was {timecheck._fmt(created)} in "
                    f"{copy.label} ({when}), and what was read of the change journal has no BASIC_INFO_CHANGE record "
                    f"for it: {timecheck.CAN_BE_UNREAD} it was changed outside NTFS (a direct MFT write)", "note"))
            elif covered:
                report.findings.append(timecheck.Finding(
                    "history", segment, paths.get(segment, f"@{segment}"),
                    f"$SI created is {timecheck._fmt(now[key])} now but was {timecheck._fmt(created)} in "
                    f"{copy.label} ({when}), and the change journal, which covers everything since, has no "
                    f"BASIC_INFO_CHANGE record for it: changed outside NTFS (a direct MFT write)"))
            else:
                report.findings.append(timecheck.Finding(
                    "history", segment, paths.get(segment, f"@{segment}"),
                    f"$SI created is {timecheck._fmt(now[key])} now but was {timecheck._fmt(created)} in "
                    f"{copy.label} ({when}). The change journal doesn't reach back that far, so it can't say "
                    f"whether this was an API change or a direct MFT write", "note"))
    report.coverage = {"older copies": len(copies) - 1, "files compared with an older copy": compared}
    if damaged:
        report.coverage["MFT records damaged, not all compared"] = damaged
    return report


def _created_times(copy: Copy, damaged: dict[str, int]) -> dict[tuple[int, int], int]:
    """(segment, sequence) -> $SI created (ns) for every in-use MFT record of a copy; how many of its records are
    damaged goes in `damaged`, under its label."""
    fs = copy.volume.fs
    mft = fs.mft.get(0)
    if copy.volume.is_contiguous:
        copy.disk.prefetch_ranges([(copy.volume.offset + lcn * fs.cluster_size, count * fs.cluster_size)
                                   for lcn, count in mft.dataruns() if lcn is not None])
    corrupt = Corrupt()
    records = parse_mft(mft.open(), fs._record_size, corrupt=corrupt)
    if corrupt:
        damaged[copy.label] = len(corrupt)
    return {(segment, record.sequence): record.si[0] for segment, record in records.items()
            if record.in_use and record.si and record.si[0] is not None}
