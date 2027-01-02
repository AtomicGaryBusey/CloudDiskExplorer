"""ZIP records decoded from raw bytes: for carved or damaged archives, and ZIPs inside other files or a disk.

Python's zipfile starts from the end of central directory record (EOCD) and cannot list an archive that has lost its
end; Kaitai's zip.ksy sizes each member's data from its local header and so stops at the first streamed member. Here
the bytes are scanned for the PK signatures instead (APPNOTE 6.3.10) and every record found is decoded on its own:

- local file headers (PK 03 04): version, flags, method, the DOS date and time (local, in no stated zone), CRC-32,
  sizes, the name, and the extra fields that matter to an examiner: Zip64 sizes, NTFS times (0x000a) and the Unix
  extended timestamp (0x5455), both UTC;
- data descriptors (PK 07 08, or the same 12 or 20 bytes without the signature) for members whose flag bit 3 says the
  sizes follow the data. The end of such a member's data is the next signature found, and the row says so;
- central directory entries (PK 01 02): the local header offset, the external attributes and the comment;
- the EOCD (PK 05 06), the Zip64 EOCD (PK 06 06) and its locator (PK 06 07).

Each central entry is paired with its local header (at the archive's start plus its offset, or failing that by name)
and disagreements in name, method, CRC or sizes are flagged: the two copies are written together, so a difference is
evidence of editing, of a different version of the member, or of damage.

Nothing here trusts a count or a length: the records are found by signature, so the EOCD's entry count never drives a
loop, every length is checked against the bytes there are, and the signatures and members kept are capped
(MAX_SIGNATURES, MAX_MEMBERS). Names are UTF-8 when flag bit 11 says so, otherwise code page 437.

Read from bytes the caller has read; nothing here writes.
"""

from __future__ import annotations

import collections
import datetime
import re
import struct
from dataclasses import dataclass, field

from . import codepages

MAX_SCAN_BYTES = 256 << 20     # bytes one scan reads at most (the caller reads them; see read_range)
MAX_SIGNATURES = 500_000       # PK signatures looked at, at most: 10 MB of PK 03 04 is 2.6 million
MAX_MEMBERS = 100_000          # local headers, central entries and end records kept, at most
MAX_ARCHIVES = 64              # archive starts (from EOCDs) a central entry's local header offset is tried against
MAX_COMMENT = 1024             # bytes of a comment decoded
MAX_NAME = 1024                # bytes of a name decoded; a longer one is cut, with a note
MAX_EXTRA_FIELDS = 16          # extra fields of one record decoded (a real one has a few)

LOCAL, CENTRAL, DESCRIPTOR, EOCD, ZIP64_EOCD, ZIP64_LOCATOR = (b"PK\x03\x04", b"PK\x01\x02", b"PK\x07\x08",
                                                               b"PK\x05\x06", b"PK\x06\x06", b"PK\x06\x07")
_SIGNATURES = re.compile(rb"PK(?:\x03\x04|\x01\x02|\x07\x08|\x05\x06|\x06\x06|\x06\x07)")
_ENDS = (LOCAL, CENTRAL, DESCRIPTOR, EOCD, ZIP64_EOCD)   # what can follow a member's data

MAX_METHOD = 99                # the highest compression method APPNOTE numbers (AES)
METHODS = {0: "stored", 1: "shrunk", 6: "imploded", 8: "deflated", 9: "deflate64", 12: "bzip2", 14: "lzma",
           93: "zstd", 95: "xz", 98: "ppmd", 99: "aes"}
FILETIME_EPOCH = 116_444_736_000_000_000


@dataclass
class Member:
    """One member: its local header, its central entry, or both."""
    record: str                         # local, central or both
    offset: int | None = None           # of the local header in the scanned bytes
    central_offset: int | None = None   # of the central entry
    name: str = ""
    version: int | None = None          # version needed to extract
    flags: int = 0
    method: int | None = None
    dos_time: str | None = None         # as written: local, no zone
    crc: int | None = None
    compressed_size: int | None = None
    uncompressed_size: int | None = None
    data_offset: int | None = None      # where the data starts
    data_end: int | None = None
    times: dict = field(default_factory=dict)   # mtime, atime, ctime -> UTC text, from the extra fields
    external_attributes: int | None = None
    local_header_offset: int | None = None      # as the central entry gives it (from the archive's start)
    comment: str | None = None
    unnamed: dict = field(default_factory=dict)     # name, comment -> its bytes, where the record says no character set and they are not ASCII
    read_as: str | None = None          # the character set that these were read in: a guess
    mismatch: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def encrypted(self) -> bool:
        return bool(self.flags & 1)


@dataclass
class End:
    """An EOCD, a Zip64 EOCD or a Zip64 locator."""
    record: str                         # eocd, zip64-eocd, zip64-locator
    offset: int
    entries: int | None = None
    cd_size: int | None = None
    cd_offset: int | None = None
    comment: str | None = None
    unnamed: dict = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    read_as: str | None = None
    disk: int | None = None             # the disk this record is on (EOCD, Zip64 EOCD, locator: the Zip64 EOCD's)
    disks: int | None = None            # locator: the total number of disks
    record_size: int | None = None      # Zip64 EOCD: its size field (the bytes after it)


@dataclass
class Scan:
    members: list[Member] = field(default_factory=list)
    ends: list[End] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def dos_time(time: int, date: int) -> str | None:
    """MS-DOS date and time as written (local, in no zone): 2024-03-01 12:00:00, or None when it is not a date."""
    year, month, day = 1980 + (date >> 9), (date >> 5) & 15, date & 31
    hour, minute, second = time >> 11, (time >> 5) & 63, (time & 31) * 2
    try:
        return datetime.datetime(year, month, day, hour, minute, second).strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None


def _filetime(value: int) -> str | None:
    if not value or value >= 0x7FFFFFFFFFFFFFFF:
        return None
    seconds, rest = divmod(value - FILETIME_EPOCH, 10_000_000)
    try:
        when = datetime.datetime(1970, 1, 1) + datetime.timedelta(seconds=seconds)
    except OverflowError:
        return None
    return when.strftime("%Y-%m-%dT%H:%M:%S") + f".{rest:07d}Z"


def _unix(value: int) -> str:
    return (datetime.datetime(1970, 1, 1) + datetime.timedelta(seconds=value)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _text(raw: bytes, utf8: bool) -> str:
    return raw.decode("utf-8", "replace") if utf8 else raw.decode("cp437")


def _read_old_names(records: list) -> None:
    """Names and comments whose record says no character set, read as codepages.names reads those of an archive: all together, with a note on each record."""
    places = [(one, what, raw) for one in records for what, raw in one.unnamed.items()]
    old = []
    for one, what, raw in places:
        try:
            setattr(one, what, raw.decode("utf-8"))
            one.notes.append(f"{what} in UTF-8 without the UTF-8 flag")
        except UnicodeDecodeError:
            old.append((one, what, raw))
    for (one, what, _), (text, _, said, codec) in zip(old, codepages.names([(raw, "cp437") for _, _, raw in old], [False] * len(old))):
        setattr(one, what, text)
        one.read_as = codec
        if (said := said.replace("its name says", f"its {what} says")) not in one.notes:
            one.notes.append(said)


def _name(data: bytes, start: int, length: int, utf8: bool, member: Member) -> str:
    if length > MAX_NAME:
        member.notes.append(f"the name is {length} bytes: only the first {MAX_NAME} are given")
        length = MAX_NAME
    raw = data[start:start + length]
    if not utf8 and not raw.isascii():
        member.unnamed["name"] = raw
    return _text(raw, utf8)


def _extra(raw: bytes, member: Member, central: bool, sizes: list) -> dict:
    """Decode the extra fields into member.times; Zip64 values fill in the 0xFFFFFFFF ones in `sizes` (uncompressed,
    compressed, local header offset), in that order. Returns {header id: data} for the rest."""
    fields, pos, count = {}, 0, 0
    while pos + 4 <= len(raw):
        count += 1
        if count > MAX_EXTRA_FIELDS:
            member.notes.append(f"more than {MAX_EXTRA_FIELDS} extra fields: the rest are not read")
            return fields
        tag, size = struct.unpack_from("<HH", raw, pos)
        data = raw[pos + 4:pos + 4 + size]
        if len(data) < size:
            member.notes.append(f"extra field 0x{tag:04x} runs past the extra area")
        pos += 4 + size
        fields.setdefault(tag, data)
        if tag == 0x0001:           # Zip64: only the values whose header field is 0xFFFFFFFF, in order
            at = 0
            for i, value in enumerate(sizes):
                if value == 0xFFFFFFFF and at + 8 <= len(data):
                    sizes[i], = struct.unpack_from("<Q", data, at)
                    at += 8
        elif tag == 0x000A:         # NTFS: 4 reserved, then tag 1 (24 bytes: mtime, atime, ctime FILETIMEs)
            at = 4
            while at + 4 <= len(data):
                sub, length = struct.unpack_from("<HH", data, at)
                if sub == 1 and length >= 24 and at + 28 <= len(data):
                    for key, value in zip(("mtime", "atime", "ctime"), struct.unpack_from("<QQQ", data, at + 4)):
                        text = _filetime(value)
                        if text:
                            member.times[f"ntfs_{key}"] = text
                at += 4 + length
        elif tag == 0x5455 and data:   # extended timestamp: flags, then mtime, atime, ctime present by flag
            flags, at = data[0], 1      # (the central copy holds the mtime only)
            for bit, key in ((1, "mtime"), (2, "atime"), (4, "ctime")):
                if flags & bit and at + 4 <= len(data):
                    member.times.setdefault(key, _unix(struct.unpack_from("<i", data, at)[0]))
                    at += 4
                elif central:
                    break
    if pos != len(raw):
        member.notes.append("the extra area ends in the middle of a field")
    if 0x9901 in fields:
        member.notes.append("WinZip AES encryption")
    if 0x0017 in fields:
        member.notes.append("strong encryption header")
    return fields


def _local(data: bytes, pos: int, ends=None, base: int = 0) -> Member | None:
    if pos + 30 > len(data):
        return Member("local", offset=pos, notes=["the local header is cut off by the end of the scanned bytes"])
    (version, flags, method, time, date, crc, csize, usize, name_len,
     extra_len) = struct.unpack_from("<HHHHHIIIHH", data, pos + 4)
    m = Member("local", offset=pos, version=version, flags=flags, method=method, dos_time=dos_time(time, date),
               crc=crc)
    if m.dos_time is None:
        m.notes.append(f"the DOS date and time are not a date: 0x{date:04x} 0x{time:04x}")
    end = pos + 30 + name_len + extra_len
    m.name = _name(data, pos + 30, name_len, bool(flags & 0x800), m)
    sizes = [usize, csize, None]
    fields = _extra(memoryview(data)[pos + 30 + name_len:end], m, False, sizes)
    m.uncompressed_size, m.compressed_size = sizes[0], sizes[1]
    m.data_offset = end
    if end > len(data):
        m.notes.append("the name or extra field runs past the end of the scanned bytes")
        return m
    if flags & 8:
        _descriptor(data, m, 0x0001 in fields, ends, base)
    else:
        m.data_end = end + m.compressed_size
        if m.data_end > len(data):
            m.notes.append(f"its data ({m.compressed_size} bytes) runs past the end of the scanned bytes")
    return m


def _descriptor(data: bytes, m: Member, zip64: bool, ends=None, base: int = 0) -> None:
    """Flag bit 3: the CRC and sizes follow the data. The data ends at the next signature: a descriptor's own (PK 07
    08), or the next record's with an unsigned descriptor just before it."""
    m.notes.append("streamed (flag bit 3): sizes in a data descriptor")
    hits = _next_signatures(data, m.data_offset, ends=ends)
    for sig_pos in hits:
        signed = data[sig_pos:sig_pos + 4] == DESCRIPTOR
        for wide in ((True, False) if zip64 else (False, True)):
            fmt = "<IQQ" if wide else "<III"
            size = struct.calcsize(fmt)
            at = sig_pos + 4 if signed else sig_pos - size
            if at < m.data_offset or at + size > len(data):
                continue
            crc, csize, usize = struct.unpack_from(fmt, data, at)
            data_end = sig_pos if signed else at
            if csize == data_end - m.data_offset:
                m.crc, m.compressed_size, m.uncompressed_size = crc, csize, usize
                m.data_end = data_end
                m.notes.append(f"end found by the next signature: a {'signed' if signed else 'unsigned'} "
                               f"{'Zip64 ' if wide else ''}descriptor at {base + at - (4 if signed else 0)}")
                return
        if not signed:
            break                   # a record follows and no descriptor before it fits: the data is not here
    m.notes.append("no data descriptor matched the bytes up to the next signature: sizes unknown")


def _end_signatures(data: bytes) -> tuple[list[int], list[bytes]]:
    """(positions, signatures) of every signature that can end a member's data, found once per scan (bounded by
    MAX_SIGNATURES), so each streamed member's search is a lookup, not a new pass over the bytes."""
    positions, kinds = [], []
    for n, match in enumerate(_SIGNATURES.finditer(data)):
        if n >= MAX_SIGNATURES:
            break
        if match.group() in _ENDS:
            positions.append(match.start())
            kinds.append(match.group())
    return positions, kinds


def _next_signatures(data: bytes, start: int, limit: int = 64, ends=None) -> list[int]:
    """Positions of the next signatures that could end a member's data, from `start` (bounded)."""
    import bisect

    positions, kinds = ends if ends is not None else _end_signatures(data)
    found = []
    for i in range(bisect.bisect_left(positions, start), min(len(positions), bisect.bisect_left(positions, start)
                                                                 + limit)):
        found.append(positions[i])
        if kinds[i] != DESCRIPTOR:
            break
    return found


def _central(data: bytes, pos: int) -> Member:
    if pos + 46 > len(data):
        return Member("central", central_offset=pos, notes=["the central entry is cut off by the end of the scanned "
                                                            "bytes"])
    (_made, version, flags, method, time, date, crc, csize, usize, name_len, extra_len, comment_len, _disk,
     _internal, external, local_offset) = struct.unpack_from("<HHHHHHIIIHHHHHII", data, pos + 4)
    m = Member("central", central_offset=pos, version=version, flags=flags, method=method,
               dos_time=dos_time(time, date), crc=crc, external_attributes=external)
    start = pos + 46
    utf8 = bool(flags & 0x800)
    m.name = _name(data, start, name_len, utf8, m)
    sizes = [usize, csize, local_offset]
    _extra(memoryview(data)[start + name_len:start + name_len + extra_len], m, True, sizes)
    m.uncompressed_size, m.compressed_size, m.local_header_offset = sizes
    comment = data[start + name_len + extra_len:start + name_len + extra_len + min(comment_len, MAX_COMMENT)]
    if comment:
        m.comment = _text(comment, utf8)
        if not utf8 and not comment.isascii():
            m.unnamed["comment"] = comment
    if start + name_len + extra_len + comment_len > len(data):
        m.notes.append("the name, extra field or comment runs past the end of the scanned bytes")
    return m


def _end(data: bytes, pos: int, sig: bytes) -> End:
    if sig == EOCD:
        if pos + 22 > len(data):
            return End("eocd", pos, notes=["cut off by the end of the scanned bytes"])
        disk, _cd_disk, _here, entries, cd_size, cd_offset, comment_len = struct.unpack_from("<HHHHIIH", data, pos + 4)
        comment = data[pos + 22:pos + 22 + min(comment_len, MAX_COMMENT)]
        e = End("eocd", pos, entries, cd_size, cd_offset, comment.decode("cp437") if comment else None, disk=disk)
        if not comment.isascii():
            e.unnamed["comment"] = comment
        if pos + 22 + comment_len > len(data):
            e.notes.append("its comment runs past the end of the scanned bytes")
        return e
    if sig == ZIP64_EOCD:
        if pos + 56 > len(data):
            return End("zip64-eocd", pos, notes=["cut off by the end of the scanned bytes"])
        size, _made, _needed, disk, _cd_disk, _here, entries, cd_size, cd_offset = struct.unpack_from(
            "<QHHIIQQQQ", data, pos + 4)
        return End("zip64-eocd", pos, entries, cd_size, cd_offset, disk=disk, record_size=size)
    if pos + 20 > len(data):
        return End("zip64-locator", pos, notes=["cut off by the end of the scanned bytes"])
    disk, eocd64, disks = struct.unpack_from("<IQI", data, pos + 4)
    return End("zip64-locator", pos, cd_offset=eocd64, disk=disk, disks=disks,
               notes=[f"Zip64 EOCD at {eocd64} from the archive's start"])


ZIP64_EOCD_MIN = 56             # a Zip64 EOCD's fixed part, signature to central directory offset (APPNOTE 4.3.14)


def zip64_ends(ends: list[End]) -> set[int]:
    """Where each Zip64 EOCD ends, by its size field: a locator found at one of these is confirmed by it. Worked out
    once per scan, so checking every locator is a lookup, not a pass over the end records (the commit security review
    of 46f0ae9: up to MAX_MEMBERS locators against as many records)."""
    return {z.offset + 12 + z.record_size for z in ends if z.record == "zip64-eocd" and z.record_size is not None}


def central_offsets(result: "Scan") -> list[int]:
    """Where the central entries found begin, sorted: an end record with one just before it is an archive's."""
    return sorted(m.central_offset for m in result.members if m.central_offset is not None)


def end_implausible(e: End, base: int = 0, confirmed: set[int] | frozenset = frozenset(),
                    centrals: list[int] | None = None) -> str | None:
    """Why an end record is not confirmed to be one, or None: random bytes hold PK 05 06 and PK 06 07 by chance
    (once in every 4 GiB each), and their fields then name places no archive can have. `base` is where the scanned
    bytes start in the file or disk. A locator a Zip64 EOCD ends at (`confirmed`, from zip64_ends) is confirmed by
    it; one with none is only suspect when its numbers are impossible too. An EOCD is confirmed by a central
    directory entry where it says its directory is (`centrals`, from central_offsets), wherever the archive begins:
    the tail of an archive whose start is not in the bytes scanned, and the last part of a split archive, are real
    (the adversarial review of 2026-11-12: both were called "not an end record")."""
    if e.record == "zip64-locator" and e.cd_offset is not None:
        why = []
        if e.disks == 0 or (e.disks is not None and e.disk is not None and e.disk >= e.disks):
            why.append(f"disk {e.disk} of {e.disks} disks")
        if e.cd_offset > base + e.offset - ZIP64_EOCD_MIN:
            why.append(f"its Zip64 EOCD at {e.cd_offset} from the archive's start puts that start before byte 0")
        if why and e.offset not in confirmed:
            return "not a Zip64 locator: " + "; ".join(why)
        return None
    if e.record in ("eocd", "zip64-eocd") and e.cd_size is not None and e.cd_offset is not None:
        if e.record == "eocd" and (e.cd_size == 0xFFFFFFFF or e.cd_offset == 0xFFFFFFFF):
            return None         # the real values are in the Zip64 EOCD
        if e.cd_size + e.cd_offset > base + e.offset:
            import bisect

            # its directory, cd_size bytes ending at this record (or at the Zip64 records before it): a central
            # entry found there confirms it
            # (a directory larger than the bytes before the record cannot be there: without that check a huge
            # cd_size made the window the whole scan, and any central entry anywhere confirmed a chance record:
            # the second adversarial review of 2026-11-12)
            lo = e.offset - e.cd_size - 128
            at = bisect.bisect_left(centrals or (), lo)
            if e.cd_size and e.cd_size <= e.offset and centrals and at < len(centrals) and centrals[at] < e.offset:
                return None
            return (f"not confirmed: its central directory ({e.cd_size} bytes at {e.cd_offset} from the archive's "
                    f"start) would begin the archive before byte 0, and no central directory entry is found before "
                    f"it: random bytes that hold the signature, or an archive whose directory is not in the bytes "
                    f"scanned" + (f" (it says it is on disk {e.disk} of a split archive)" if e.disk else ""))
    return None


def scan(data: bytes, base: int = 0) -> Scan:
    """Every ZIP record in `data`, paired up. Never raises on any input; bounded by MAX_SIGNATURES and MAX_MEMBERS.
    `base` is where `data` starts in the file or disk: the positions the notes give are counted from there, as
    rows(result, base) counts the rows'."""
    result = Scan()
    if len(data) > MAX_SCAN_BYTES:
        data = data[:MAX_SCAN_BYTES]
        result.notes.append(f"only the first {MAX_SCAN_BYTES} bytes are scanned")
    locals_, centrals = [], []
    claimed = set()             # descriptor positions a member's data ended at
    seen = orphans = implausible = failed = 0
    ends = _end_signatures(data)
    for match in _SIGNATURES.finditer(data):
        seen += 1
        if seen > MAX_SIGNATURES or len(locals_) + len(centrals) + len(result.ends) >= MAX_MEMBERS:
            result.notes.append(f"stopped at byte {base + match.start()}: more than {MAX_SIGNATURES} signatures or "
                                f"{MAX_MEMBERS} members")
            break
        pos, sig = match.start(), match.group()
        method_at = pos + (8 if sig == LOCAL else 10)
        if sig in (LOCAL, CENTRAL) and method_at + 2 <= len(data) and \
                struct.unpack_from("<H", data, method_at)[0] > MAX_METHOD:
            implausible += 1    # no method is numbered above 99: the signature is in other data
            continue
        try:
            if sig == LOCAL:
                m = _local(data, pos, ends, base)
                locals_.append(m)
                if m.data_end is not None and data[m.data_end:m.data_end + 4] == DESCRIPTOR:
                    claimed.add(m.data_end)
            elif sig == CENTRAL:
                centrals.append(_central(data, pos))
            elif sig == DESCRIPTOR:
                orphans += pos not in claimed
            else:
                result.ends.append(_end(data, pos, sig))
        except (struct.error, ValueError, OverflowError) as exc:   # a guard: every length is checked above
            failed += 1
            if failed <= 20:
                result.notes.append(f"record at {base + pos} not decoded: {exc}")
    if implausible:
        result.notes.append(f"{implausible} local or central signature(s) skipped: the method field there is above "
                            f"{MAX_METHOD}, so they are not headers")
    if orphans:
        result.notes.append(f"{orphans} data descriptor signature(s) no streamed member ended at")
    _read_old_names([*locals_, *centrals, *result.ends])
    try:
        _pair(locals_, centrals, result)
    except Exception as exc:     # a guard: a crafted pair must not end the scan without its records
        result.notes.append(f"local and central records not paired: {type(exc).__name__}: {exc}"[:300])
    return result


def _bases(ends: list[End]) -> list[int]:
    """The archive starts the EOCDs give: where the central directory begins less its offset."""
    bases = []
    for e in ends:
        if e.record in ("eocd", "zip64-eocd") and e.cd_size is not None and e.cd_offset is not None:
            start = e.offset - e.cd_size
            if e.record == "eocd" and (e.cd_size == 0xFFFFFFFF or e.cd_offset == 0xFFFFFFFF):
                continue
            bases.append(start - e.cd_offset)
    return bases


def _pair(locals_: list[Member], centrals: list[Member], result: Scan) -> None:
    by_offset = {m.offset: m for m in locals_}
    by_name: dict[str, collections.deque] = {}
    for m in locals_:
        by_name.setdefault(m.name, collections.deque()).append(m)
    bases = sorted(set(_bases(result.ends)))[:MAX_ARCHIVES]
    paired = set()
    for c in centrals:
        local = None
        if c.local_header_offset is not None:
            # at an archive start an EOCD gives plus the entry's offset; failing that, by name
            for base in bases:
                candidate = by_offset.get(base + c.local_header_offset)
                if candidate is not None and id(candidate) not in paired:
                    local = candidate
                    break
            same = by_name.get(c.name)
            while local is None and same:       # each local is looked at once: no quadratic walk
                candidate = same.popleft()
                if id(candidate) not in paired:
                    local = candidate
                    c.notes.append("paired with its local header by name: no EOCD puts one at its offset")
        if local is None:
            c.notes.append(f"no local header found for local header offset {c.local_header_offset} from the archive's "
                           f"start")
            result.members.append(c)
            continue
        paired.add(id(local))
        result.members.append(_merge(local, c))
    for m in locals_:
        if id(m) not in paired:
            result.members.append(m)
    result.members.sort(key=lambda m: m.offset if m.offset is not None else m.central_offset or 0)


def _merge(local: Member, c: Member) -> Member:
    m = local
    m.record = "both"
    m.central_offset, m.external_attributes, m.comment = c.central_offset, c.external_attributes, c.comment
    m.local_header_offset = c.local_header_offset
    for key, value in c.times.items():
        m.times.setdefault(key, value)
    if local.name != c.name:
        m.mismatch.append(f"name: local {local.name!r}, central {c.name!r}")
    if local.method != c.method:
        m.mismatch.append(f"method: local {local.method}, central {c.method}")
    sizes_known = not (local.flags & 8) or local.data_end is not None
    for what, a, b in (("crc", local.crc, c.crc), ("compressed size", local.compressed_size, c.compressed_size),
                       ("uncompressed size", local.uncompressed_size, c.uncompressed_size)):
        if sizes_known and a is not None and b is not None and a != b:
            m.mismatch.append(f"{what}: local {a:#x}, central {b:#x}" if what == "crc"
                              else f"{what}: local {a}, central {b}")
    if local.dos_time != c.dos_time:
        m.mismatch.append(f"DOS time: local {local.dos_time}, central {c.dos_time}")
    if (local.flags & 1) != (c.flags & 1):
        m.mismatch.append("encrypted flag differs")
    if not sizes_known:
        m.crc, m.compressed_size, m.uncompressed_size = c.crc, c.compressed_size, c.uncompressed_size
        m.notes.append("sizes and CRC from the central entry")
    m.notes.extend(n for n in c.notes if n not in m.notes)
    return m


COLUMNS = ["offset", "record", "name", "method", "flags", "encrypted", "crc", "compressed_size", "uncompressed_size",
           "dos_time", "mtime", "atime", "ctime", "data_offset", "central_offset", "external_attributes", "comment",
           "mismatch", "implausible", "note",
           # what offset, data_offset and central_offset are counted from, and the same places counted from the volume's
           # start where the volume's bytes were what was asked for
           "offset_base", "volume_offset", "volume_data_offset", "volume_central_offset"]


def rows(result: Scan, base: int = 0, counted_from: str = "file", volume_start: int | None = None):
    """One dict per member, then one per end record; offsets plus `base` (where the scanned bytes start), counted
    from `counted_from` ("file" or "disk"); with `volume_start` (the volume's first byte on the disk) also from the
    volume's start."""
    for row in _rows(result, base):
        row["offset_base"] = counted_from
        for key in ("offset", "data_offset", "central_offset"):
            row[f"volume_{key}"] = None if volume_start is None or row[key] is None else row[key] - volume_start
        yield row


def _read_as(codec: str | None) -> dict:
    return {"text_encoding": codec, "text_encoding_basis": "guessed"} if codec else {}


def _rows(result: Scan, base: int):
    def at(value):
        return None if value is None else base + value

    for m in result.members:
        times = m.times
        yield {"offset": at(m.offset if m.offset is not None else m.central_offset), "record": m.record,
               "name": m.name, "method": None if m.method is None else METHODS.get(m.method, str(m.method)),
               "flags": None if m.version is None else f"0x{m.flags:04x}", "encrypted": m.encrypted,
               "crc": None if m.crc is None else f"{m.crc:08x}", "compressed_size": m.compressed_size,
               "uncompressed_size": m.uncompressed_size, "dos_time": m.dos_time,
               "mtime": times.get("ntfs_mtime") or times.get("mtime"),
               "atime": times.get("ntfs_atime") or times.get("atime"),
               "ctime": times.get("ntfs_ctime") or times.get("ctime"),
               "data_offset": at(m.data_offset) if m.offset is not None else None,
               "central_offset": at(m.central_offset),
               "external_attributes": None if m.external_attributes is None else f"0x{m.external_attributes:08x}",
               "comment": m.comment, "mismatch": "; ".join(m.mismatch) or None, "implausible": None,
               "note": "; ".join(m.notes) or None, **_read_as(m.read_as)}
    confirmed, centrals = zip64_ends(result.ends), central_offsets(result)
    for e in result.ends:
        notes = list(e.notes)
        if e.entries is not None:
            notes.insert(0, f"{e.entries} entries, central directory {e.cd_size} bytes at {e.cd_offset} from the "
                            f"archive's start")
        yield {**{c: None for c in COLUMNS}, "data_offset": None, "central_offset": None, "offset": base + e.offset, "record": e.record, "comment": e.comment,
               "implausible": end_implausible(e, base, confirmed, centrals), "note": "; ".join(notes) or None, **_read_as(e.read_as)}


def read_range(fh, size: int, offset: int, length: int | None) -> tuple[bytes, list[str]]:
    """The bytes from `offset` for `length` (to the end when None), at most MAX_SCAN_BYTES, with notes."""
    notes = []
    end = size if length is None else min(size, offset + length)
    if end - offset > MAX_SCAN_BYTES:
        notes.append(f"only {MAX_SCAN_BYTES} bytes ({MAX_SCAN_BYTES >> 20} MiB) from {offset} are scanned, of "
                     f"{end - offset}: the rest is not; scan on from the summary's next_offset, which is a little "
                     f"before the end of this scan so that a record lying across it is whole in the next (records "
                     f"in that overlap are given by both)")
        end = offset + MAX_SCAN_BYTES
    if offset >= size:
        return b"", [f"offset {offset} is past the end ({size} bytes)"]
    fh.seek(offset)
    parts, left = [], end - offset
    while left > 0:
        chunk = fh.read(min(left, 4 << 20))
        if not chunk:
            notes.append(f"the read ended early at {end - left}")
            break
        parts.append(chunk)
        left -= len(chunk)
    return b"".join(parts), notes

