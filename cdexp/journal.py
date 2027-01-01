"""The NTFS change journal ($Extend/$UsnJrnl:$J) as a listing: `cdexp journal`.

Every record, with its reasons, the file and parent references (segment-sequence), and a path
reconstructed from the journal itself where it can be: a record names only the file, so the parent
directory's name comes from the journal's own records for that directory (the name it had then, even
if it was renamed or deleted later), or else from the index when the live directory still has the same
sequence number. A parent known to neither is shown as `<parent SEGMENT-SEQ>`, and
one whose record the disk's source did not give as `<parent SEGMENT-SEQ, not read>`.

Record versions: Windows NTFS writes version 2 (all 551,956 records on three test volumes).
Version 3 (128-bit file IDs; ReFS, and NTFS when asked for) is read too: on NTFS its IDs' low 64 bits are the
NTFS reference; on ReFS the ID is (directory object ID in the high 64 bits, ordinal in the low 64), the ID
Windows reports, and the journal is the data of "Change Journal" in the metadata directory (object 0x520). Version 4 records (range tracking, which lists changed byte ranges and has no name or
time) are counted, not listed.

Rules (`--rules`) use the format of ntfstool's `usn.analyze` (https://github.com/thewhiteninja/ntfstool,
MIT, by thewhiteninja): a JSON list of {"id", "description", "severity", "rule": {"filename": REGEX,
"reason": ["+FLAG", "-FLAG"], "attributes": ["+FLAG", ...]}}. A record matches when the regex matches its
whole name and each "+" flag is set and each "-" flag is clear. One difference: names are matched
ignoring case, as NTFS compares them (ntfstool's matching is case-sensitive, so a rule written for
`mimikatz.exe-....pf` misses the upper-case Prefetch name Windows writes). We add one key, "path": a
REGEX for the whole reconstructed path. The built-in set (`--rules default`) is our own.
"""

from __future__ import annotations

import fnmatch
import json
import re
import struct
from collections import Counter
from dataclasses import dataclass, field
from importlib import resources

from .account import NOT_READ
from .mftfast import filetime_ns, split_ref
from .unread import failed_because, needed, unanswered

REASONS = {
    0x1: "DATA_OVERWRITE", 0x2: "DATA_EXTEND", 0x4: "DATA_TRUNCATION", 0x10: "NAMED_DATA_OVERWRITE",
    0x20: "NAMED_DATA_EXTEND", 0x40: "NAMED_DATA_TRUNCATION", 0x100: "FILE_CREATE", 0x200: "FILE_DELETE",
    0x400: "EA_CHANGE", 0x800: "SECURITY_CHANGE", 0x1000: "RENAME_OLD_NAME", 0x2000: "RENAME_NEW_NAME",
    0x4000: "INDEXABLE_CHANGE", 0x8000: "BASIC_INFO_CHANGE", 0x10000: "HARD_LINK_CHANGE",
    0x20000: "COMPRESSION_CHANGE", 0x40000: "ENCRYPTION_CHANGE", 0x80000: "OBJECT_ID_CHANGE",
    0x100000: "REPARSE_POINT_CHANGE", 0x200000: "STREAM_CHANGE", 0x400000: "TRANSACTED_CHANGE",
    0x800000: "INTEGRITY_CHANGE", 0x1000000: "DESIRED_STORAGE_CLASS_CHANGE", 0x80000000: "CLOSE",
}
ATTRIBUTES = {
    0x1: "READONLY", 0x2: "HIDDEN", 0x4: "SYSTEM", 0x10: "DIRECTORY", 0x20: "ARCHIVE", 0x40: "DEVICE",
    0x80: "NORMAL", 0x100: "TEMPORARY", 0x200: "SPARSE_FILE", 0x400: "REPARSE_POINT", 0x800: "COMPRESSED",
    0x1000: "OFFLINE", 0x2000: "NOT_CONTENT_INDEXED", 0x4000: "ENCRYPTED", 0x8000: "INTEGRITY_STREAM",
    0x10000: "VIRTUAL", 0x20000: "NO_SCRUB_DATA", 0x40000: "RECALL_ON_OPEN", 0x400000: "RECALL_ON_DATA_ACCESS",
}
SOURCES = {0x1: "DATA_MANAGEMENT", 0x2: "AUXILIARY_DATA", 0x4: "REPLICATION_MANAGEMENT",
           0x8: "CLIENT_REPLICATION_MANAGEMENT"}
DIRECTORY = 0x10

READ_CHUNK = 16 << 20       # bytes of $J parsed at once: whole 4 KiB pages
_V2 = struct.Struct("<IHHQQQQIIIIHH")
_V3 = struct.Struct("<IHH16s16sQQIIIIHH")


@dataclass
class Record:
    usn: int
    time: int | None           # ns since 1970
    reason: int
    ref: tuple[int, int]       # (segment, sequence)
    parent: tuple[int, int]
    name: str
    attributes: int
    source: int
    security_id: int
    version: int
    path: str = ""
    rules: list[str] = field(default_factory=list)


def flag_names(value: int, table: dict[int, str]) -> list[str]:
    names = [name for bit, name in table.items() if value & bit]
    rest = value & ~sum(table)
    return names + ([f"0x{rest:x}"] if rest else [])


def parse(buf: bytes, counts: Counter, id128: bool = False, directory_low: bool = False):
    """Yield the version 2 and 3 records in one run of $J data; count every version seen in `counts`. With id128
    (ReFS), a version 3 record's IDs are kept whole as (directory object ID, ordinal): the directory is the high 64
    bits on ReFS 3.x and the low 64 bits on ReFS 1.x (directory_low; seen on Windows Server 2012 R2)."""
    off = 0
    while off + 8 <= len(buf):
        length, major = struct.unpack_from("<IH", buf, off)
        if length == 0:
            # records never span a 4 KiB USN page, whose end is zeros after the last that fits. Zeros can come before one
            # as well (38 records after 320 zero bytes in a Windows Server 2012 R2's): on to what is not zero in this page
            page = (off // 4096 + 1) * 4096
            rest = len(buf[off:page].lstrip(b"\0"))
            off = max(off + 8, (min(page, len(buf)) - rest) & ~7) if rest else page
            continue
        if length < 0x3C or length > 4096 or off + length > len(buf) or major not in (2, 3, 4):
            off += 8
            continue
        counts[major] += 1
        if major in (2, 3):
            layout = _V2 if major == 2 else _V3
            if length < layout.size:
                # a record that says it is shorter than its version's fixed part: not one read (a 60-75 byte
                # version 3 record raised struct.error and ended the analysis: the engineering review's D-411)
                off += 8
                continue
            (_, _, _, fref, pref, usn, ts, reason, source, sec, attrs, nlen, noff) = layout.unpack_from(buf, off)
            name = buf[off + noff:off + noff + nlen].decode("utf-16-le", "replace") if noff + nlen <= length else ""
            if major == 3 and id128:  # ReFS: (directory object ID, ordinal)
                step = 1 if directory_low else -1
                ref = struct.unpack_from("<QQ", fref)[::step]
                parent = struct.unpack_from("<QQ", pref)[::step]
                yield Record(usn, filetime_ns(ts), reason, ref, parent, name, attrs, source, sec, major)
            else:
                if major == 3:  # FILE_ID_128: on NTFS the low 64 bits are the file reference
                    fref, pref = struct.unpack_from("<Q", fref)[0], struct.unpack_from("<Q", pref)[0]
                yield Record(usn, filetime_ns(ts), reason, split_ref(fref), split_ref(pref), name, attrs, source,
                             sec, major)
        off += (length + 7) & ~7


MAX_NAMESAKES = 100         # files looked at that have the change journal's name, where $Extend does not list it


class NoJournal(LookupError):
    """The volume was read, and has no change journal."""


class NotKnown(Exception):
    """Whether the volume has a change journal could not be told."""


def record(fs):
    """The change journal's file record: by its path, or the one that `locate` found where $Extend is damaged."""
    return fs.mft.get(getattr(fs, "cdexp_journal", None) or "$Extend/$UsnJrnl")


def _in_extend(fs, ref: int) -> bool:
    """Whether a file record says that its folder is $Extend, which is record 11 on every NTFS volume that has it."""
    from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE
    from dissect.ntfs.util import segment_reference

    with needed():
        try:
            return any(segment_reference(name.attribute.attr.ParentDirectory) == 11
                       for name in fs.mft.get(ref).attributes[ATTRIBUTE_TYPE_CODE.FILE_NAME])
        except Exception as exc:
            if unanswered(exc) is not None:
                raise
            return False


def locate(fs, db) -> str | None:
    """Find an NTFS volume's change journal, for `record` to give. None where $Extend lists it, else a note on how it was
    found: by its own file record in the volume's index `db`, where the folder is damaged.

    NoJournal only where the folder was read and does not list it, and no file record in use says that it is the journal: a
    damaged record or folder was taken for that too (the cdexp MCP server's list, 2026-12-26). Any other error is that of
    the lookup: whether there is a journal is then not known."""
    try:
        with needed():
            fs.mft.get("$Extend/$UsnJrnl")
        return None
    except Exception as exc:
        if unanswered(exc) is not None:
            raise
        failed = exc
    absent = isinstance(failed, FileNotFoundError) and str(failed).startswith("File not found")
    # Anyone can give a file this name and this stream: the journal's own record names $Extend as its folder
    named = db.execute("SELECT ref, path FROM entries WHERE name = '$UsnJrnl' COLLATE NOCASE AND kind = 'file' AND deleted = 0 "
                       "AND streams LIKE '%\"$J\"%' ORDER BY ref LIMIT ?", (MAX_NAMESAKES + 1,)).fetchall()
    own = [ref for ref, _ in named[:MAX_NAMESAKES] if _in_extend(fs, ref)]
    if own:
        fs.cdexp_journal = own[0]
        why = ("the folder $Extend does not list it: the folder's list is damaged or was changed" if absent else
               f"looking it up in the folder $Extend failed ({failed_because(failed)})")
        more = f"; records {', '.join(map(str, own[1:6]))} say the same of themselves and were not read" if own[1:] else ""
        return (f"the change journal was read by its own file record, {own[0]}, which is in use and names $Extend as its "
                f"folder; {why}{more}")
    from .cli import _printable

    elsewhere = [path for _, path in named[:MAX_NAMESAKES]]
    others = (f". A file elsewhere has the journal's name and a stream of its name, and is not it: {_printable(elsewhere[0])}"
              if elsewhere else "")
    if not absent:
        raise failed
    if len(named) > MAX_NAMESAKES:
        raise NotKnown(f"the folder $Extend does not list one, but more than {MAX_NAMESAKES} files have its name and a stream "
                       f"of its name, and the rest were not looked at{others}")
    raise NoJournal(others)


def look_for(session) -> str | None:
    """`locate` for an analysis that goes on without a journal, and says so where it reads it: only the note, if any."""
    try:
        return locate(session.volume.fs, session.index.db)
    except Exception as exc:
        if unanswered(exc) is not None:
            raise
        return None


def read(volume, disk, log, counts: Counter):
    """Yield every version 2 and 3 record of the volume's journal, oldest first."""
    fs = volume.fs
    own = record(fs)
    runs = own.dataruns("$J")
    if volume.is_contiguous:
        ranges = [(volume.offset + lcn * fs.cluster_size, count * fs.cluster_size) for lcn, count in runs
                  if lcn is not None]
        log(f"prefetching the USN journal ({sum(length for _, length in ranges) / 2**20:.0f} MiB)")
        disk.prefetch_ranges(ranges)
    fh = own.open("$J")
    # Each stretch of allocated clusters (adjacent runs joined), read from its 4 KiB USN page boundary in chunks of
    # whole pages: a record never spans a page, so none is split. Run by run, a page across two runs (clusters under
    # 4 KiB, a fragmented $J) lost its records there, and parse's page arithmetic counted from the run's start, not
    # the page's (the engineering review's D-411)
    spans, position = [], 0
    for lcn, count in runs:
        size = count * fs.cluster_size
        if lcn is not None:
            if spans and spans[-1][1] == position:
                spans[-1][1] += size
            else:
                spans.append([position, position + size])
        position += size
    for start, end in spans:
        at = start - start % 4096
        while at < end:
            fh.seek(at)
            chunk = fh.read(min(READ_CHUNK, end - at + (-(end - at) % 4096)))
            if not chunk:
                break
            yield from parse(chunk, counts)
            at += READ_CHUNK


def refs_journal(fs):
    """The ReFS change journal's data stream, or None if the volume has none."""
    for e in fs.list(0x520):
        if e.name == "Change Journal" and not e.is_dir:
            streams = {s.name: s for s in fs.streams(e)}
            return streams.get("")
    return None


def read_refs(volume, disk, log, counts: Counter):
    """Yield every version 2 and 3 record of a ReFS volume's journal, oldest first (sparse ranges skipped)."""
    fs = volume.fs
    stream = refs_journal(fs)
    if stream is None:
        return
    runs = fs.physical_runs(stream)
    if volume.is_contiguous:
        ranges = [(volume.offset + lcn * fs.cluster, count * fs.cluster) for lcn, count in runs if lcn is not None]
        log(f"prefetching the USN journal ({sum(length for _, length in ranges) / 2**20:.0f} MiB)")
        disk.prefetch_ranges(ranges)
    position = 0
    for lcn, count in runs:
        size = count * fs.cluster
        if lcn is not None:
            yield from parse(fs.read(stream, position, size), counts, id128=True,
                             directory_low=getattr(fs, "v1", False))
        position += size


DELETED_FOLDER = "/$Extend/$Deleted"
MAX_UNLINKED = 1_000_000        # files deleted through $Extend\$Deleted whose earlier name is kept


class RefsPaths:
    """Paths for ReFS journal records: a directory's ID is (its object ID, 0); object IDs are never reused, so a
    directory the index still has is the same directory. Names the journal itself gives win (as for NTFS)."""

    ROOT = (0x600, 0)

    def __init__(self, live: dict[int, str]):
        self.live = live                           # packed ref (object ID << 32) -> path, from the index
        self.names: dict = {}
        self.ahead: dict = {}

    _names = staticmethod(lambda record: bool(record.attributes & DIRECTORY) and not record.reason & 0x1000)

    def learn_ahead(self, record) -> None:
        if self._names(record) and record.ref not in self.ahead:
            self.ahead[record.ref] = (record.parent, record.name)

    def learn(self, record) -> None:
        if self._names(record):
            self.names[record.ref] = (record.parent, record.name)

    def directory(self, ref, depth: int = 0) -> str:
        if ref == self.ROOT:
            return ""
        known = self.names.get(ref) or self.ahead.get(ref)
        if known and depth < 64:
            parent, name = known
            return f"{self.directory(parent, depth + 1)}/{name}"
        live = self.live.get(ref[0] << 32 | ref[1])
        if live is not None:
            return "" if live == "/" else live
        return f"<parent {ref[0]:#x}:{ref[1]:#x}>"

    def path(self, record) -> str:
        return f"{self.directory(record.parent)}/{record.name}"

    @staticmethod
    def before_delete(record) -> None:
        return None

    @staticmethod
    def file_now(ref) -> None:
        return None                 # ReFS object IDs are not reused; not looked up here


class Paths:
    """Reconstruct a record's path: its own name under its parent's path at that time.

    The journal is read twice. The first pass learns every directory's name (`learn_ahead`): when the
    journal has wrapped, a folder's creation is gone, and its files' records come before the folder's
    own deletion or rename record, the only place left that names it. The second pass learns again as
    it goes (`learn`), so a record uses the name its parent had most recently before it, and falls back
    to a later name only when no earlier one is left.
    """

    def __init__(self, fs, live: dict[int, str]):
        self.fs, self.live = fs, live
        # Windows 10 and later delete a file at once (a POSIX delete) by renaming it into $Extend\$Deleted, under a
        # name made of its file ID, before its FILE_DELETE record: file -> (its folder, its name) before that
        self.unlinked: dict[tuple[int, int], tuple[tuple[int, int], str]] = {}
        self._old: dict[tuple[int, int], tuple[tuple[int, int], str]] = {}
        self.names: dict[tuple[int, int], tuple[tuple[int, int], str]] = {}
        self.ahead: dict[tuple[int, int], tuple[tuple[int, int], str]] = {}
        self._seq: dict[int, int | None] = {}
        self.not_read: set[int] = set()     # segments whose record the disk's source did not give

    @staticmethod
    def _names(record: Record) -> bool:
        return bool(record.attributes & DIRECTORY) and not record.reason & 0x1000  # not the RENAME_OLD_NAME side

    def learn_ahead(self, record: Record) -> None:
        if self._names(record) and record.ref not in self.ahead:
            self.ahead[record.ref] = (record.parent, record.name)
        ref = tuple(record.ref)
        if record.reason & 0x1000:              # RENAME_OLD_NAME
            if len(self._old) < MAX_UNLINKED:
                self._old[ref] = (tuple(record.parent), record.name)
        elif record.reason & 0x2000:            # RENAME_NEW_NAME
            old = self._old.pop(ref, None)
            if old and len(self.unlinked) < MAX_UNLINKED and self.directory(record.parent) == DELETED_FOLDER:
                self.unlinked[ref] = old

    def learn(self, record: Record) -> None:
        if self._names(record):
            self.names[record.ref] = (record.parent, record.name)

    def before_delete(self, record: Record) -> str | None:
        """Where a record's file was before a POSIX delete, when its path is in $Extend\\$Deleted: its own folder and
        name, or its folder's when that was deleted first. None elsewhere, and where the journal lacks the rename."""
        if not self.path(record).startswith(DELETED_FOLDER + "/"):
            return None
        parent, name = self.unlinked.get(tuple(record.ref), (tuple(record.parent), record.name))
        path = f"{self.directory(parent, before=True)}/{name}"
        return None if path.startswith(DELETED_FOLDER + "/") else path

    def _live(self, segment: int) -> tuple[int | None, bool]:
        """(sequence number, in use) of the volume's MFT record `segment` now, read once."""
        if segment not in self._seq:
            try:
                header = self.fs.mft.get(segment).header
                self._seq[segment] = (header.SequenceNumber, bool(header.Flags & 1))
            except Exception as exc:
                self._seq[segment] = (None, False)
                if unanswered(exc) is not None:
                    self.not_read.add(segment)
        return self._seq[segment]

    def _live_seq(self, segment: int) -> int | None:
        return self._live(segment)[0]

    def file_now(self, ref: tuple[int, int]) -> str | None:
        """Whether the file a record is about is on the volume now: its MFT record by segment and sequence. Two
        files can have the same path at once (a placeholder made and deleted as a download starts, then the
        download renamed to its name): this tells them apart."""
        seq, in_use = self._live(ref[0])
        if seq is None:
            return NOT_READ if ref[0] in self.not_read else None
        if seq == ref[1]:
            return "on the volume" if in_use else "deleted (its MFT record is free)"
        return (f"deleted; its MFT record now holds another file (sequence {seq})" if in_use else
                f"deleted; its MFT record was used again since (sequence {seq}) and is free")

    def directory(self, ref: tuple[int, int], depth: int = 0, before: bool = False) -> str:
        """`before`: a folder deleted into $Extend\\$Deleted under the name it had before."""
        if ref[0] == 5:
            return ""
        known = (self.unlinked.get(ref) if before else None) or self.names.get(ref) or self.ahead.get(ref)
        if known and depth < 64:
            parent, name = known
            return f"{self.directory(parent, depth + 1, before)}/{name}"
        if ref[0] in self.live and self._live_seq(ref[0]) == ref[1]:
            return "" if self.live[ref[0]] == "/" else self.live[ref[0]]
        return f"<parent {ref[0]}-{ref[1]}" + (", not read>" if ref[0] in self.not_read else ">")

    def path(self, record: Record) -> str:
        return f"{self.directory(record.parent)}/{record.name}"


@dataclass
class Rule:
    id: str
    description: str
    severity: str
    name: re.Pattern | None = None
    path: re.Pattern | None = None
    reason: tuple[int, int] = (0, 0)       # (mask, value)
    attributes: tuple[int, int] = (0, 0)

    def match(self, record: Record) -> bool:
        return ((self.name is None or self.name.fullmatch(record.name) is not None)
                and (self.path is None or self.path.fullmatch(record.path) is not None)
                and record.reason & self.reason[0] == self.reason[1]
                and record.attributes & self.attributes[0] == self.attributes[1])


def _flags(values: list[str], table: dict[int, str], what: str) -> tuple[int, int]:
    inverse = {name: bit for bit, name in table.items()}
    mask = value = 0
    for item in values:
        bit = inverse.get(item[1:].upper().removeprefix("USN_REASON_").removeprefix("FILE_ATTRIBUTE_"))
        if item[:1] not in "+-" or len(item) < 2 or bit is None:
            raise ValueError(f'invalid {what} "{item}": use +NAME or -NAME, NAME one of {", ".join(inverse)}')
        mask |= bit
        if item[0] == "+":
            value |= bit
    return mask, value


def load_rules(source: str) -> list[Rule]:
    """Rules from a file, or the built-in set for "default"."""
    if source == "default":
        text = resources.files("cdexp").joinpath("rules/journal-default.json").read_text(encoding="utf-8")
    else:
        with open(source, encoding="utf-8") as fh:
            text = fh.read()
    rules = []
    for item in json.loads(text):       # DOTALL: NTFS can hold a name with a line break in it, which would pass by every rule
        spec = item["rule"]
        unknown = set(spec) - {"filename", "path", "reason", "attributes"}
        if unknown:
            raise ValueError(f'rule {item["id"]}: unknown key(s) {", ".join(sorted(unknown))}')
        rules.append(Rule(
            item["id"], item.get("description", ""), item.get("severity", ""),
            re.compile(spec["filename"], re.IGNORECASE | re.DOTALL) if "filename" in spec else None,
            re.compile(spec["path"], re.IGNORECASE | re.DOTALL) if "path" in spec else None,
            _flags(spec.get("reason", []), REASONS, "reason"),
            _flags(spec.get("attributes", []), ATTRIBUTES, "attribute")))
    return rules


@dataclass
class Filter:
    reasons: int = 0                       # any of these
    since: int | None = None
    until: int | None = None
    name: str | tuple | list | None = None  # a glob, or several (any of them), case-insensitive
    segment: int | None = None
    sequence: int | None = None            # with segment: that one file (a segment is reused with a new sequence)

    def match(self, record: Record) -> bool:
        if self.segment is None:
            wanted = True
        elif self.sequence is None:
            wanted = self.segment in (record.ref[0], record.parent[0])
        else:
            wanted = (self.segment, self.sequence) in (tuple(record.ref), tuple(record.parent))
        return ((not self.reasons or record.reason & self.reasons)
                and (self.since is None or (record.time is not None and record.time >= self.since))
                and (self.until is None or (record.time is not None and record.time <= self.until))
                and wanted
                and (self.name is None or self.name_matches(record.name)))

    def names(self) -> list[str]:
        if self.name is None:
            return []
        return [self.name] if isinstance(self.name, str) else [n for n in self.name if n]

    def name_matches(self, text: str) -> bool:
        lowered = text.lower()
        return any(fnmatch.fnmatch(lowered, glob.lower()) for glob in self.names())


def parse_ref(text) -> tuple[int, int | None]:
    """SEGMENT or SEGMENT-SEQUENCE (as journal rows show a file: 223154-6), decimal or 0x hex."""
    if isinstance(text, int):
        return text, None
    segment, _, sequence = str(text).strip().partition("-")
    try:
        return int(segment, 0), (int(sequence, 0) if sequence else None)
    except ValueError:
        raise ValueError(f"not a segment or SEGMENT-SEQUENCE: {text!r}") from None


UNRESOLVED = "<parent "      # how Paths.directory names a folder neither the journal nor the volume places


def reason_mask(names: list[str]) -> int:
    inverse = {name: bit for bit, name in REASONS.items()}
    mask = 0
    for name in names:
        for part in name.replace("|", ",").split(","):
            key = part.strip().upper().removeprefix("USN_REASON_")
            if key not in inverse:
                raise ValueError(f'unknown reason "{part}": one of {", ".join(inverse)}')
            mask |= inverse[key]
    return mask


@dataclass
class Summary:
    """What a whole journal says at a glance: totals per reason, and where deletions and renames bunch up."""
    records: int = 0
    first: int | None = None
    last: int | None = None
    reasons: Counter = field(default_factory=Counter)
    deleted_in: Counter = field(default_factory=Counter)
    renamed_in: Counter = field(default_factory=Counter)
    deletes_per_minute: Counter = field(default_factory=Counter)
    rules: Counter = field(default_factory=Counter)

    def add(self, record: Record) -> None:
        self.records += 1
        if record.time is not None:
            self.first = record.time if self.first is None else min(self.first, record.time)
            self.last = record.time if self.last is None else max(self.last, record.time)
        for rule in record.rules:
            self.rules[rule] += 1
        # One change to a file is written as several records, each repeating the reasons so far; the
        # last one adds CLOSE and holds them all. Counting CLOSE records counts each change once.
        if not record.reason & 0x80000000:
            return
        for name in flag_names(record.reason & ~0x80000000, REASONS):
            self.reasons[name] += 1
        directory = record.path.rsplit("/", 1)[0] or "/"
        if record.reason & 0x200:
            self.deleted_in[directory] += 1
            if record.time is not None:
                self.deletes_per_minute[(record.time // 60_000_000_000, directory)] += 1
        if record.reason & 0x2000:
            self.renamed_in[directory] += 1

    def as_dict(self, time) -> dict:
        busiest = [{"minute": time(minute * 60_000_000_000), "directory": directory, "deletions": count}
                   for (minute, directory), count in self.deletes_per_minute.most_common(5)]
        return {"records": self.records, "first": time(self.first), "last": time(self.last),
                "changes by reason (CLOSE records)": dict(self.reasons.most_common()),
                "deletions by directory": dict(self.deleted_in.most_common(10)),
                "renames by directory": dict(self.renamed_in.most_common(10)),
                "busiest minutes for deletion": busiest,
                **({"rule matches": dict(self.rules.most_common())} if self.rules else {})}


def bodyfile_line(record: Record, printable) -> str:
    """One Sleuth Kit bodyfile line; the journal time goes in all four time columns."""
    seconds = 0 if record.time is None else record.time // 1_000_000_000
    name = f"{printable(record.path)} ($UsnJrnl: {'|'.join(flag_names(record.reason, REASONS))})"
    mode = "d/drwxr-xr-x" if record.attributes & DIRECTORY else "r/rrwxr-xr-x"
    return "|".join(["0", name.replace("|", "\\|"), str(record.ref[0]), mode, "0", "0", "0", *[str(seconds)] * 4])
