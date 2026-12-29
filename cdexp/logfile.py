"""NTFS $LogFile: the log records still in the file, decoded into operations on MFT records and indexes.

NTFS logs each change to its metadata before making it: a redo and an undo operation, the MFT record or
index buffer they act on, and the bytes they write. The log is circular, so it holds the most recent
changes only. Records carry no time; the times in a listing are the ones the logged bytes write
($STANDARD_INFORMATION, $FILE_NAME).

The file: two restart pages (RSTR), then pages that hold copies of log pages, then the circular area of
log record pages (RCRD), each fixed up like an MFT record. LFS 1.1 keeps two copies of the log's tail; 2.0
(Windows 8 and later, while the volume is mounted) keeps 32 "fast" pages written in turn, and the circular
area starts after them. Windows 8 and later turn a log back into 1.1 at a clean dismount but keep that
layout; an older 1.1 log starts its circular area after the two tail pages.

A record's LSN encodes its file offset, so a record is accepted only where its LSN maps back to the page
it was found in, or, in a copy, to the page it copies (which page that is comes from the records' LSNs, not
from the copy's header). A copy can be newer than the page in the circular area: on a live volume, the
newest records can be in the copies only. Every version of a page is read; stale pages elsewhere never
pass. Older records that the current pass of the log has not overwritten yet do pass, and are real: they
come from earlier passes. A record that does not fit on its page continues on the next one, in the version
of that page from the same pass (the one whose first record is the next after it). Where two records claim
the same page, the newer one has it, and the other is reported in `Log.unjoined`.

The size is the volume's own statement, so the file is read in pieces, of which only the log pages are kept, and of a file
larger than MAX_LOG only the part around its newest records is read (`Log.skipped`, `Log.partly`). A page that cannot be
read, or whose sectors do not belong together, costs the records in it (`Log.unread`, `Log.broken`).

Layouts and operation names: ntfs-3g's logfile.h and ntfsrecover.h (GPLv2+, Anton Altaparmakov and
Jean-Pierre André), used as a reference only; the 2.0 layout is not in them, and comes from the volumes
below (it matches the fast-page description in logfileparser.com's $LogFile guide). Checked against two
volumes made by Windows: tests/fixtures/ntfs-logfile.vhd.xz (LFS 1.1, after a clean dismount) and the VHDX
copied while attached in tests/fixtures/vhdx-windows.tar.xz (LFS 2.0).
Every length and offset comes from the evidence: each is bounds-checked, and malformed records are skipped.
"""

from __future__ import annotations

import io
import struct
from bisect import bisect_left
from dataclasses import dataclass, field

from .damaged import MAX_FAILED, Budget, Gaps, around
from .journal import ATTRIBUTES, flag_names
from .mftfast import apply_fixups, filetime_ns, split_ref

# NTFS log operations by number. 35-37 appeared in Windows 10 and have no public names.
OPERATIONS = (
    "Noop", "CompensationLogRecord", "InitializeFileRecordSegment", "DeallocateFileRecordSegment",
    "WriteEndOfFileRecordSegment", "CreateAttribute", "DeleteAttribute", "UpdateResidentValue",
    "UpdateNonresidentValue", "UpdateMappingPairs", "DeleteDirtyClusters", "SetNewAttributeSizes",
    "AddIndexEntryRoot", "DeleteIndexEntryRoot", "AddIndexEntryAllocation", "DeleteIndexEntryAllocation",
    "WriteEndOfIndexBuffer", "SetIndexEntryVcnRoot", "SetIndexEntryVcnAllocation", "UpdateFileNameRoot",
    "UpdateFileNameAllocation", "SetBitsInNonresidentBitMap", "ClearBitsInNonresidentBitMap", "HotFix",
    "EndTopLevelAction", "PrepareTransaction", "CommitTransaction", "ForgetTransaction",
    "OpenNonresidentAttribute", "OpenAttributeTableDump", "AttributeNamesDump", "DirtyPageTableDump",
    "TransactionTableDump", "UpdateRecordDataRoot", "UpdateRecordDataAllocation",
)
INIT_RECORD, DEALLOCATE_RECORD, WRITE_END_OF_RECORD = 2, 3, 4
CREATE_ATTRIBUTE, DELETE_ATTRIBUTE, UPDATE_RESIDENT, UPDATE_MAPPING_PAIRS = 5, 6, 7, 9
INDEX_ENTRY_OPS = {12, 13, 14, 15}  # Add/DeleteIndexEntryRoot, Add/DeleteIndexEntryAllocation
ACTS_ON_MFT, ACTS_ON_INDX = 2, 8    # NTFS_LOG_RECORD_HEADER attribute flags

CLIENT_RECORD, RESTART_RECORD = 1, 2
MAX_LOG = 256 << 20                 # read of one log's circular area: Windows makes it 64 MiB at most unless told otherwise
PIECE = 4 << 20
HEAD = 1 << 20                      # looked at for the restart pages, and for what is there instead of them
FAST_PAGES = 32                     # LFS 2.0: the copies of log pages between the restart pages and the log
_LFS_CLIENT = struct.Struct("<QQQIHHIIH")      # LFS_RECORD_HEADER (0x30 bytes, flags at 0x28)
NTFS_LOG_HEADER = struct.Struct("<HHHHHHHHHHHHQ")  # NTFS_LOG_RECORD_HEADER (0x20 bytes, then the LCN list)
_FILE_NAME = struct.Struct("<QQQQQQQIIBB")     # $FILE_NAME through the name's length and namespace
DOS_NAMESPACE = 2                               # an 8.3 name kept beside the long name (Win32 1, both 3, POSIX 0)
_ATTR = struct.Struct("<IIBBHHH")              # attribute header: type, length, non-resident, name ...
_SI_FIELDS = ((0, "created"), (8, "modified"), (16, "changed"), (24, "accessed"))


def operation_name(number: int) -> str:
    return OPERATIONS[number] if number < len(OPERATIONS) else f"Operation{number}"


def fixup(page: bytes) -> bytes | None:
    """The page with its update sequence array applied, or None if a sector's check value is wrong."""
    buf = bytearray(page)
    return bytes(buf) if len(buf) >= 8 and apply_fixups(buf) else None


@dataclass
class LogRecord:
    lsn: int
    previous: int        # the client's previous LSN (0 for the first record of a transaction)
    undo_next: int
    kind: int            # CLIENT_RECORD or RESTART_RECORD (a checkpoint)
    transaction: int
    flags: int
    body: bytes          # the client data: an NTFS log record (header and data) for a client record
    in_copy: bool = False  # found only in a copy of its page (a tail or fast page), not in the circular area


@dataclass
class Log:
    version: tuple[int, int]
    current_lsn: int
    log_page: int
    records: list[LogRecord]   # by LSN
    # Records that run onto pages a newer record continues on, or onto missing pages: their header is in the
    # log, their body is not (whole). By LSN.
    unjoined: list[int] = field(default_factory=list)
    skipped: int = 0           # bytes of the file that were not read, as it is larger than MAX_LOG
    unread: int = 0            # bytes of what was read of it that cannot be read
    broken: int = 0            # log pages whose sectors do not belong together, or that do not hold what was there
    # [first, end) of the LSNs that can have been in what was not read: broken and unreadable pages, and what comes after the
    # newest record in the part of a large log that was skipped. In order, and apart from each other
    missing: list[tuple[int, int]] = field(default_factory=list)
    # The newest LSN found (0: none), where the restart page names a later one that is not in `missing` either: else None. It is
    # said, and changes no verdict: whoever can write the restart page would have the say
    beyond: int | None = None
    loose: int = 0             # log pages that hold no record, and can be the rest of one whose beginning is not there

    def partly(self) -> str:
        """What is said of a log that was not read whole, else ""."""
        said = []
        if self.skipped:
            said.append(f"the $LogFile is larger than cdexp reads of one ({MAX_LOG >> 20} MiB): the part up to its newest records "
                        f"was read, and {self.skipped} bytes with older ones were not")
        if self.unread:
            said.append(f"{self.unread} bytes of the $LogFile cannot be read: the records of the log pages there are missing")
        if self.broken:
            said.append(f"{self.broken} log page(s) of the $LogFile are damaged (their sectors do not belong together, or "
                        "they do not hold what the log had there: a write that was cut off, damage, or a change made by hand): "
                        "their records are missing")
        if self.loose:
            said.append(f"{self.loose} log page(s) of the $LogFile hold no record, and nothing shows what they belong to: the rest "
                        "of a record whose beginning was written over or is damaged, or records that were wiped")
        if self.beyond is not None:
            said.append(f"the $LogFile's restart page names a record (LSN {self.current_lsn}) "
                        + (f"later than any found ({self.beyond}): its newest records were wiped, or the restart page was changed"
                           if self.beyond else "and none is found: its records were wiped, or the restart page was changed"))
        return "; ".join(said)

    def damage(self) -> dict | None:
        """What `partly` says, as numbers; None where it says nothing."""
        if not self.partly():
            return None
        newest = max([*(r.lsn for r in self.records), *self.unjoined], default=0)
        return {"unread_bytes": self.unread, "broken_pages": self.broken, "loose_pages": self.loose,
                "skipped_bytes": self.skipped, "newest_missing": self.beyond is not None or any(
                    end > newest + 1 for _, end in self.missing), "not_read": False}


NOT_READ = {"unread_bytes": None, "broken_pages": None, "loose_pages": None, "skipped_bytes": None, "newest_missing": True,
            "not_read": True}           # Log.damage of a log that no part of was read


def missing_restart(head: bytes, tail: bytes) -> str:
    """Why neither restart page is there, in plain words, from what the file holds instead (its first and last HEAD bytes)."""
    if not head:
        return "no LFS restart page: the $LogFile is empty"
    if not any(head) and not any(tail):
        return ("no LFS restart page: the $LogFile is all zeros where it was read (its start and end): wiped, or "
                "never initialised; Windows writes restart pages when it formats or mounts the volume")
    if head.count(0xFF) == len(head):
        return ("no LFS restart page: the $LogFile is all 0xFF where it was read, the empty log a format or a reset "
                "writes, without its restart pages")
    if head[:4] == b"BAAD" or head[4096:4100] == b"BAAD":
        return "no LFS restart page: the restart page is marked BAAD (a write that did not complete)"
    if b"RCRD" in head:
        return ("no LFS restart page: damaged; log record pages (RCRD) are there, but neither restart page (at 0 "
                "and 4 KiB) is")
    return (f"no LFS restart page: neither restart page (at 0 and 4 KiB) holds one (the file starts "
            f"{bytes(head[:8]).hex()}): not a $LogFile's contents, or written over")


def _places(area: int, size: int, newest: int) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
    """What is read of a circular area [area, size) larger than MAX_LOG, as (start, end): what leads up to byte `newest`, and
    a part after it, as the restart page can be older than the newest records."""
    def around(start: int, end: int) -> list[tuple[int, int]]:
        if start < area:
            return [(size - (area - start), size), (area, end)]
        return [(start, end)] if end <= size else [(start, size), (area, area + end - size)]

    if not area < newest <= size:
        newest = size
    ahead = MAX_LOG // 8
    return around(newest - (MAX_LOG - ahead), newest), around(newest, newest + ahead)


def read(source) -> Log:
    """Every log record of a $LogFile (its bytes, or an open file), by LSN. NTFS keeps two restart pages, at 0 and 4 KiB: the
    second is read when the first is gone."""
    fh = io.BytesIO(source) if isinstance(source, (bytes, bytearray)) else source
    size = fh.seek(0, io.SEEK_END)

    failing, bad = Budget(MAX_FAILED), []

    def part(start: int, length: int) -> bytes:
        """These bytes, what cannot be read of them as zeros."""
        found, gone = around(fh, start, length, failing)
        bad.extend(gone)
        return found

    data = part(0, min(size, HEAD))
    at = 0
    restart = fixup(data[:4096]) if data[:4] == b"RSTR" else None
    for second in (4096, 8192, 16384, 65536):   # the second copy is one system page in: its size not known yet
        if restart is not None:
            break
        if data[second:second + 4] == b"RSTR":
            restart = fixup(data[second:second + 4096])
            at = second if restart is not None else 0
    if restart is None:
        why = missing_restart(data, part(max(0, size - HEAD), min(size, HEAD)))
        raise ValueError(f"no LFS restart page: {Gaps(bad).size} bytes where one can be cannot be read, and the rest holds none"
                         if Gaps(bad).over(0, 2 * 65536) else why)
    system_page, log_page, ra_offset, minor, major = struct.unpack_from("<IIHhh", restart, 0x10)
    if log_page not in (4096, 8192, 16384, 65536) or system_page not in (4096, 8192, 16384, 65536):
        raise ValueError("unexpected LFS page sizes")
    if at and at != system_page:
        raise ValueError(f"an LFS restart page at {at}, not one system page ({system_page}) in")
    restart = fixup(data[at:at + system_page]) or restart
    ra = restart[ra_offset:]
    if len(ra) < 0x28:
        raise ValueError("unexpected LFS restart area")
    # LFS_RESTART_AREA: CurrentLsn (8), LogClients, ClientFreeList, ClientInUseList, Flags (2 each),
    # SeqNumberBits (4) at 0x10, ..., RecordHeaderLength (2) at 0x24, LogPageDataOffset (2) at 0x26.
    current_lsn = struct.unpack_from("<Q", ra, 0)[0]
    seq_bits = struct.unpack_from("<I", ra, 0x10)[0]
    data_offset = struct.unpack_from("<H", ra, 0x26)[0]
    if not 8 < seq_bits < 64 or not 0x28 <= data_offset <= log_page // 2:
        raise ValueError("unexpected LFS restart area")

    def offset_of(lsn: int) -> int:
        return ((lsn << seq_bits) & 0xFFFFFFFFFFFFFFFF) >> (seq_bits - 3)

    def header_at(page: bytes, pos: int):
        lsn, previous, undo_next, length, _seq, _client, kind, tid, flags = _LFS_CLIENT.unpack_from(page, pos)
        if lsn == 0 or kind not in (CLIENT_RECORD, RESTART_RECORD) or length > 1 << 20:
            return None
        return lsn, previous, undo_next, length, kind, tid, flags

    pages, broken, unused, blank = {}, set(), b"\xff" * log_page, set()

    def take(start: int, end: int) -> None:
        """Keep the log pages of [start, end), which begins at one."""
        end = min(end, size)
        while start + log_page <= end:
            piece = part(start, min(PIECE, (end - start) // log_page * log_page))
            for within in range(0, len(piece) - log_page + 1, log_page):
                if start + within in pages:
                    continue
                raw = piece[within : within + log_page]
                page = fixup(raw) if raw[:4] == b"RCRD" else None
                if page is not None:
                    pages[start + within] = page
                else:                                       # Windows fills a new log with 0xFF: zeros are damage
                    (blank if raw == unused else broken).add(start + within)
            start += PIECE

    copies_start = 2 * system_page
    area = copies_start + FAST_PAGES * log_page
    before, after = [], []
    skipped, ahead = 0, set()       # the pages after the newest record the restart page knows, where not all are read
    if size - copies_start <= MAX_LOG:
        take(copies_start, size)
    else:
        take(copies_start, area)
        last = area + (size - area) // log_page * log_page
        newest = offset_of(current_lsn) // log_page * log_page + log_page
        before, after = _places(area, last, newest)
        for start, end in before:
            take(start, end)
        known = set(pages)
        for start, end in after:
            take(start, end)
        ahead = set(pages) - known
        skipped = max(0, last - area - MAX_LOG)

    def own_records(off: int) -> bool:
        return any((h := header_at(pages[off], pos)) and offset_of(h[0]) == off + pos
                   for pos in range(data_offset, log_page - _LFS_CLIENT.size + 1, 8))

    if major < 2:
        tail_end = copies_start + 2 * log_page
        if any(own_records(off) for off in pages if tail_end <= off < area) or area >= size:
            area = tail_end
    # Every version of each page of the circular area: the page itself, then the copies of it.
    versions: dict[int, list[tuple[bytes, bool]]] = {}
    for off, page in pages.items():
        if off >= area:
            versions.setdefault(off, []).append((page, False))
    for off, page in pages.items():
        if copies_start <= off < area:
            for pos in range(data_offset, log_page - _LFS_CLIENT.size + 1, 8):
                h = header_at(page, pos)
                target = offset_of(h[0]) - pos if h else -1
                if h and target % log_page == 0 and area <= target <= size - log_page:
                    versions.setdefault(target, []).append((page, True))
                    break

    records: dict[int, LogRecord] = {}
    first_lsn: dict[tuple[int, int], int] = {}   # (page, version) -> the LSN of its first record
    # Records that run past their page, joined in a second pass. Only one per version of a page: such a
    # record ends the page's scan.
    spanning = []
    for off, found in versions.items():
        for index, (page, is_copy) in enumerate(found):
            pos = data_offset
            while pos + _LFS_CLIENT.size <= log_page:
                h = header_at(page, pos)
                if h is None or offset_of(h[0]) != off + pos:
                    pos += 8  # not a record header: the rest of a record from the page before, or unused space
                    continue
                lsn, previous, undo_next, length, kind, tid, flags = h
                first_lsn.setdefault((off, index), lsn)
                header = LogRecord(lsn, previous, undo_next, kind, tid, flags, page[pos + 0x30 : pos + 0x30 + length],
                                   is_copy)
                if len(header.body) == length:
                    records.setdefault(lsn, header)
                else:
                    spanning.append((header, off, length))
                pos += (0x30 + length + 7) & ~7

    if skipped:
        # After the newest record lie the oldest ones, and what joins the two was not read: a gap in the LSNs that whoever
        # takes a log for continuous (history.stitch_logs) would not know of
        read_up_to = [lsn for (off, _), lsn in first_lsn.items() if off not in ahead]
        oldest = min(read_up_to, default=0)
        records = {lsn: record for lsn, record in records.items() if lsn >= oldest}
        spanning = [one for one in spanning if one[0].lsn >= oldest]

    def continuation(at: int, lsn: int) -> int | None:
        """The version of the page at `at` that continues the record `lsn`: the one from the same pass, whose
        first record comes next after it, or else one with no record of its own (all continuation)."""
        best = None
        for index in range(len(versions.get(at, []))):
            if (at, index) in continued:
                continue
            first = first_lsn.get((at, index))
            if first is None:
                best = best if best is not None and first_lsn.get((at, best)) is not None else index
            elif first > lsn and (best is None or first_lsn.get((at, best)) is None or first < first_lsn[(at, best)]):
                best = index
        return best

    # In a real log each version of a page continues one record; where two claim one (an earlier pass's record
    # whose pages the current pass has since written over), the newer record has it.
    record_pages = (size - area) // log_page
    per_page = log_page - data_offset
    continued: set[tuple[int, int]] = set()
    unjoined = []
    for header, off, length in sorted(spanning, key=lambda item: -item[0].lsn):
        if header.lsn in records:
            continue  # joined from another version of its page
        parts, have = [header.body], len(header.body)
        needed = -(-(length - have) // per_page)
        current, used = off, []
        if needed < record_pages:
            for _ in range(needed):
                current += log_page
                if current + log_page > size:
                    current = area
                index = continuation(current, header.lsn)
                if index is None:
                    break
                used.append((current, index))
                parts.append(versions[current][index][0][data_offset : data_offset + length - have])
                have += len(parts[-1])
        if have == length:
            continued.update(used)
            header.body = b"".join(parts)
            records[header.lsn] = header
        else:
            unjoined.append(header.lsn)
    unjoined = sorted(set(unjoined) - set(records))
    gaps = Gaps(bad)
    newest = max([*records, *unjoined], default=current_lsn)
    newest_page = area + max(0, offset_of(newest) - area) // log_page * log_page

    # A page with no record is the rest of one that began before it. One that a record is known to go on over is explained.
    # Else it was emptied; or, for as long as one record can be, it may be the rest of one whose beginning is not there: right
    # after the newest page, which can have written over it, or after one that is damaged. Those (`loose`) are said as well.
    def emptied(page: bytes) -> bool:
        return len(set(page[data_offset:])) < 2

    with_records = {off for off, _ in first_lsn}
    # Nothing explains a page with nothing in it: no record that goes on over pages fills one with one byte, in real logs
    empty = {off for off, found in versions.items() if off not in with_records and all(emptied(page) for page, _ in found)}
    lengths = {header.lsn: length for header, _, length in spanning}
    claimed = []                            # [start, end) of what the records that are not whole go on over
    for lsn in unjoined:
        at = area + (offset_of(lsn) - area) // log_page * log_page
        left = lengths[lsn] - (log_page - (offset_of(lsn) - at) - 0x30)
        end, last = at + log_page + -(-left // per_page) * log_page, area + record_pages * log_page
        claimed.append((at + log_page, end))
        if end > last:
            claimed.append((area, area + end - last))
    claimed = Gaps(claimed)
    explained = with_records | {off for off, _ in continued} | {off for off in versions if claimed.over(off, off + log_page)}
    explained -= empty
    # The log is written in order: an unused page before one that was written was wiped, or the later one was put there. (Not
    # one after them all, though the records are of several turns: a log Windows began anew has those, and pages it never
    # wrote. Nor one among the copies: they are not written in order.) A copy with no contents was emptied; one with contents
    # and no record is not said to be anything. All these are seen in real logs with nothing wrong
    written_up_to = max((off for off in pages if off >= area), default=0)
    broken.update(off for off in blank if area <= off < written_up_to)
    broken.update(off for off, page in pages.items() if copies_start <= off < area and emptied(page))
    loose: set[int] = set()
    runs: dict[int, int] = {}               # a page with no record -> how many there are up to it, one after the other
    for off in sorted(versions, key=lambda off: (off <= newest_page, off)):     # as they were written: after the newest page first
        if off in explained:
            continue
        before_it = off - log_page if off > area else area + (record_pages - 1) * log_page
        runs[off] = runs.get(before_it, 0) + 1
        follows = before_it in loose or before_it == newest_page or before_it in broken or before_it not in pages
        if off in empty or not follows or runs[off] > (1 << 20) // per_page + 1:
            broken.add(off)
        else:
            loose.add(off)

    def missing() -> list[tuple[int, int]]:
        """The LSNs that what is damaged can have held, by where it lies: one bad page must not cast doubt on all the log
        shows (the commit security review of 991cd989: one changed bit made a note of every finding of check-times). The
        restart page's own LSN, which anyone can write, widens none (the review of 49e410fd). The log is written in order,
        round and round: what is later than the newest record can only be in the pages right after it (that of ecfc319c)."""
        gone = broken | loose
        for start, end in gaps.parts:
            start = max(start, copies_start)                # where the page begins that this is in: not at a multiple of its size
            gone.update(range(start - (start - copies_start) % log_page, end, log_page))
        if not gone and not skipped:
            return []
        shift, have = 64 - seq_bits, sorted(records)
        turn, last = newest >> shift, area + record_pages * log_page        # which time round the log it was
        page = newest_page
        out = [(lsn, lsn + 1) for lsn in unjoined]          # it began on a page that is there, and ran onto others

        def span(turn: int, off: int, length: int) -> list[tuple[int, int]]:
            """The LSNs of `length` bytes of the area from `off` on, which go on at its start in the next turn."""
            end = min(off + length, last)
            here = [(turn << shift | off >> 3, turn << shift | end >> 3)] if off < end else []
            return here + ([(turn + 1 << shift | area >> 3, turn + 1 << shift | min(area + off + length - end, last) >> 3)]
                           if off + length > last else [])

        written = {off for off, _ in first_lsn}
        at, now = page, turn
        for _ in range(record_pages - 1):
            at += log_page
            if at >= last:
                at, now = area, now + 1
            if skipped and not any(start <= at < end for start, end in before + after):
                out += span(now, at, skipped)
                break
            if at in gone:
                out += span(now, at, log_page)
            elif at not in versions or at in written:       # never written, or holding older records: the log ends before it
                break
        if any(off < area for off in gone):                 # copies: of the newest pages, if of any use
            length = FAST_PAGES * log_page
            back = offset_of(newest) - length
            first = turn << shift | back >> 3 if back >= area else \
                turn - 1 << shift | max(area, last - (area - back)) >> 3 if turn else 0
            known = current_lsn if in_area(current_lsn) else 0
            out += [(max(known, first), newest + 1), *span(turn, offset_of(newest) + 8, length)]
        for off in sorted(off for off in gone if off >= area):
            if off > page and not turn or off >= last:
                continue
            for first, end in span(turn if off <= page else turn - 1, off, log_page):
                copied = have[bisect_left(have, first):bisect_left(have, end)]      # by a copy of the page, of that turn
                out.append((copied[-1] + 1 if copied else first, end))
        return Gaps(out).parts

    def in_area(lsn: int) -> bool:
        return lsn in records and not records[lsn].in_copy
    lacking = missing()
    return Log((major, minor), current_lsn, log_page, [records[lsn] for lsn in sorted(records)], unjoined, skipped,
               gaps.size, sum(not gaps.over(off, off + log_page) for off in broken), lacking,
               max([*records, *unjoined], default=0)
               if current_lsn > max([*records, *unjoined], default=0) and not Gaps(lacking).over(current_lsn, current_lsn + 1)
               else None, len(loose))


def prefetch(volume, disk, record, log=lambda message: None) -> None:
    """Fetch the clusters of the $LogFile whose MFT record is `record` at once, where that is no more than is read of it."""
    if not volume.is_contiguous:
        return
    size = volume.fs.cluster_size
    ranges = [(volume.offset + lcn * size, count * size) for lcn, count in record.dataruns() if lcn is not None]
    total = sum(length for _, length in ranges)
    if total <= MAX_LOG:
        log(f"prefetching $LogFile ({total / 2**20:.0f} MiB)")
        disk.prefetch_ranges(ranges)


class Records(dict):
    """{lsn: NTFS log record (header and data)}; `partly`: what is said of a log that was not read whole; `missing`: Log.missing;
    `damage`: Log.damage; `unread`: a note for each copy whose log lies on sectors nobody read (history.stitch_logs)."""

    partly, missing, damage, unread = "", Gaps([]), None, ()

    def later(self, after: int, until: int, newest: int) -> bool:
        """Whether a record later than LSN `after` can be missing, of a file whose last one is `until`, by its own word: one
        that is later than the `newest` read counts only where the log can have held it."""
        return self.missing.over(until if until > newest else after + 1, until + 1)


def read_logfile(source) -> Records:
    """The client records of a $LogFile by LSN."""
    log = read(source)
    out = Records((r.lsn, r.body) for r in log.records
            if r.kind == CLIENT_RECORD and len(r.body) >= NTFS_LOG_HEADER.size)
    out.partly, out.missing, out.damage = log.partly(), Gaps(log.missing), log.damage()
    return out


# -- decoding -------------------------------------------------------------------------------------------

@dataclass
class Operation:
    lsn: int
    transaction: int
    redo: str
    undo: str
    record: int | None = None          # the MFT record acted on (or, for an index entry, the entry's file)
    attribute: str = ""                # the attribute acted on, where the log itself shows which it is
    parent: int | None = None          # for an index entry or a new record: the directory
    name: str = ""
    namespace: int | None = None       # the name's $FILE_NAME namespace: 2 is an 8.3 name (DOS) beside a long one
    details: list[str] = field(default_factory=list)
    times: dict[str, int] = field(default_factory=dict)     # field -> ns since 1970, as the redo writes it
    file_attributes: int | None = None                      # $SI file attributes, as the redo writes them
    in_copy: bool = False                                    # the record is only in a copy of its page


def _attribute_names() -> dict[int, str]:
    from .cli import NTFS_ATTRIBUTE_TYPES

    return {number: name for name, number in NTFS_ATTRIBUTE_TYPES.items()}


def _attributes(image: bytes) -> dict[int, tuple[int, int, int]]:
    """{offset: (type, length, value offset or -1 if non-resident)} of the attributes in an MFT record image."""
    out: dict[int, tuple[int, int, int]] = {}
    if len(image) < 0x18:
        return out
    offset = struct.unpack_from("<H", image, 0x14)[0]
    while offset + _ATTR.size <= len(image):
        attr_type, length, non_resident = _ATTR.unpack_from(image, offset)[:3]
        if attr_type == 0xFFFFFFFF or length < _ATTR.size or offset + length > len(image):
            break
        value = struct.unpack_from("<H", image, offset + 20)[0] if not non_resident and length >= 24 else -1
        out[offset] = (attr_type, length, value)
        offset += length
    return out


def _file_name(key: bytes) -> tuple[int, str, dict[str, int], int] | None:
    """(parent segment, name, times, namespace) of a $FILE_NAME value."""
    if len(key) < _FILE_NAME.size:
        return None
    parent, b, m, c, a, *_rest, length, namespace = _FILE_NAME.unpack_from(key)
    if _FILE_NAME.size + 2 * length > len(key):
        return None
    name = key[_FILE_NAME.size : _FILE_NAME.size + 2 * length].decode("utf-16-le", "replace")
    times = {k: t for k, v in (("created", b), ("modified", m), ("changed", c), ("accessed", a))
             if (t := filetime_ns(v)) is not None}
    return split_ref(parent)[0], name, times, namespace


def operations(log: Log, cluster_size: int, record_size: int) -> list[Operation]:
    """The log's client records decoded, oldest first; restart records become "Checkpoint" entries.

    Which attribute an operation acts on is known only where the log shows it: from the record images that
    InitializeFileRecordSegment writes and the attributes that CreateAttribute adds. A change the decoder
    does not follow forgets the attributes after it in that record, so a label is never a guess.
    """
    type_names = _attribute_names()
    layouts: dict[int, dict[int, tuple[int, int, int]]] = {}   # MFT record -> its attributes, as logged
    out = []
    for record in log.records:
        if record.kind == RESTART_RECORD:
            out.append(Operation(record.lsn, record.transaction, "Checkpoint", "", in_copy=record.in_copy))
            continue
        body = record.body
        if len(body) < NTFS_LOG_HEADER.size:
            continue
        (redo, undo, redo_off, redo_len, undo_off, undo_len, target, lcns, rec_off, attr_off, cluster_index,
         attr_flags, vcn) = NTFS_LOG_HEADER.unpack_from(body, 0)
        redo_data = body[redo_off : redo_off + redo_len] if redo_off + redo_len <= len(body) else b""
        undo_data = body[undo_off : undo_off + undo_len] if undo_off + undo_len <= len(body) else b""
        op = Operation(record.lsn, record.transaction, operation_name(redo), operation_name(undo),
                       in_copy=record.in_copy)
        out.append(op)
        if attr_flags & ACTS_ON_MFT and record_size:
            segment, within = divmod(vcn * cluster_size + cluster_index * 512, record_size)
            if within == 0:
                op.record = segment
        elif attr_flags & ACTS_ON_INDX:
            op.attribute = "$INDEX_ALLOCATION"
        else:
            op.details.append(f"open attribute {target}")
        if redo in INDEX_ENTRY_OPS or undo in INDEX_ENTRY_OPS:
            # An added entry is in the redo data; a deleted one only in the undo data.
            for entry in (redo_data, undo_data):
                if len(entry) < 16:
                    continue
                file_ref = struct.unpack_from("<Q", entry, 0)[0]
                key_length = struct.unpack_from("<H", entry, 10)[0]
                parsed = _file_name(entry[16 : 16 + key_length]) if 16 + key_length <= len(entry) else None
                if parsed:
                    in_index = op.record
                    op.record = split_ref(file_ref)[0]
                    op.parent, op.name, op.times, op.namespace = parsed
                    if in_index is not None and in_index != op.parent:
                        op.details.append(f"in the index of MFT record {in_index}")
                    break
            continue
        if op.record is None:
            continue
        layout = layouts.setdefault(op.record, {})
        if redo == INIT_RECORD and redo_data[:4] == b"FILE" and len(redo_data) >= 0x18:
            layouts[op.record] = layout = _attributes(redo_data)
            sequence, _links, _first, record_flags = struct.unpack_from("<HHHH", redo_data, 0x10)
            op.details.append(f"sequence {sequence}, " + ("directory" if record_flags & 2 else "file"))
            for offset, (attr_type, _length, value) in layout.items():
                if attr_type == 0x30 and value >= 0:
                    parsed = _file_name(redo_data[offset + value :])
                    if parsed and not op.name:
                        op.parent, op.name, _, op.namespace = parsed
            continue
        if redo == CREATE_ATTRIBUTE and len(redo_data) >= 24:
            attr_type, length, non_resident = _ATTR.unpack_from(redo_data, 0)[:3]
            value = struct.unpack_from("<H", redo_data, 20)[0] if not non_resident and length >= 24 else -1
            for offset in [o for o in layout if o >= rec_off]:
                del layout[offset]  # moved by the insertion; not followed
            layout[rec_off] = (attr_type, length, value)
            op.attribute = type_names.get(attr_type, f"type 0x{attr_type:x}")
            if attr_type == 0x30 and value >= 0:
                parsed = _file_name(redo_data[value:])
                if parsed:
                    op.parent, op.name, op.times, op.namespace = parsed
            continue
        known = layout.get(rec_off)
        if known:
            op.attribute = type_names.get(known[0], f"type 0x{known[0]:x}")
        if redo == UPDATE_RESIDENT and known and known[0] == 0x10 and known[2] >= 0:
            start = attr_off - known[2]   # where in the $SI value the redo writes
            for offset, name in _SI_FIELDS:
                if start <= offset and offset + 8 <= start + len(redo_data):
                    t = filetime_ns(struct.unpack_from("<Q", redo_data, offset - start)[0])
                    if t is not None:
                        op.times[name] = t
            if start <= 32 and 36 <= start + len(redo_data):
                op.file_attributes = struct.unpack_from("<I", redo_data, 32 - start)[0]
                if start <= 32 and 36 <= start + len(undo_data):
                    before = struct.unpack_from("<I", undo_data, 32 - start)[0]
                    op.details.append(f"attributes {'|'.join(flag_names(before, ATTRIBUTES)) or 'none'} -> "
                                      f"{'|'.join(flag_names(op.file_attributes, ATTRIBUTES)) or 'none'}")
        if redo == DELETE_ATTRIBUTE or (redo in (UPDATE_RESIDENT, UPDATE_MAPPING_PAIRS) and redo_len != undo_len) \
                or redo == WRITE_END_OF_RECORD:
            for offset in [o for o in layout if o > rec_off or (redo == DELETE_ATTRIBUTE and o == rec_off)]:
                del layout[offset]  # resized or removed: what follows moved
        if redo == DEALLOCATE_RECORD:
            layouts.pop(op.record, None)
    return out
