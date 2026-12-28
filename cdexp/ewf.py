"""Expert Witness (EnCase) images, EWF-E01: the disk inside a set of .E01, .E02, ... segment files.

Written from Joachim Metz's "Expert Witness Compression Format (EWF)" documentation (libyal/libewf,
documentation/Expert Witness Compression Format (EWF).asciidoc, GFDL 1.3), checked against images ewfacquire
writes and against Nordvik et al.'s published E01 files.

A segment file is a 13-byte header ("EVF\\x09\\x0d\\x0a\\xff\\x00", 0x01, the segment number, 0x0000) and a chain of
sections, each with a 76-byte descriptor: its type, the offset of the next section, its size, and an Adler-32 of the
descriptor. The sections used here:

    header2, header     the case's description (zlib text: UTF-16 for header2): case and evidence number,
                        examiner, notes, acquisition date, ...
    volume, disk, data  the media: chunk count, sectors per chunk, bytes per sector, sector count, the set's GUID
    sectors             the chunks of media data
    table, table2       one 4-byte entry per chunk: its offset (from the table's base offset), the top bit set when
                        the chunk is zlib-compressed; table2 is a copy, used when table fails its checksum
    error2              sectors the acquisition could not read (zeros in the image)
    hash, digest        MD5 (and SHA-1) of the media, as the acquisition computed them
    next, done          the end of a segment file, and of the last one

A stored chunk ends with an Adler-32 of its data; a compressed one is a zlib stream with its own Adler-32. Both are
checked on every read: a chunk that fails is an error, never different bytes. Everything the evidence declares
(sizes, counts, offsets) is bounded by the files that hold it. A logical evidence file (L01: "LVF" in place of
"EVF") is the same, its media data the files' data, and an ltree section that says which bytes are which file
(l01.py). EWF2 (Ex01) is read by ewf2.py; its logical form (Lx01) is recognized and refused by name.
"""

from __future__ import annotations

import io
import re
import struct
import threading
import uuid
import zlib
from bisect import bisect_right
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime

from . import bounded, neverread
from .blob import RemoteError
from .names import file_name
from . import seeking
from .unread import answered

MAGIC = b"EVF\x09\x0d\x0a\xff\x00"
LOGICAL = b"LVF\x09\x0d\x0a\xff\x00"         # EWF-L01: files, not a disk
EWF2 = (b"EVF2\x0d\x0a\x81\x00", b"LEF2\x0d\x0a\x81\x00")   # Ex01 / Lx01
DESCRIPTOR = 76
FILE_HEADER = 13
MAX_SECTIONS = 1 << 20          # per segment file: a real one has a few hundred
MAX_SEGMENTS = 99 + 22 * 26 * 26  # .E01-.E99, then .EAA-.ZZZ: the last name libewf's naming has
MAX_CHUNK = 128 << 20           # 32768 sectors of 4096 bytes: the largest chunk the formats allow
MAX_UNREAD_RANGES = 1 << 24     # of a set: ranges of sectors that its error sections list
MAX_HEADER = 16 << 20           # a decompressed header or header2 section (EnCase allows 3000 characters a field)
CACHE_BYTES = 256 << 20         # decompressed chunks kept in memory

MEDIA_TYPES = {0x00: "removable media", 0x01: "fixed disk", 0x03: "optical disc", 0x0E: "logical evidence",
               0x10: "physical memory (RAM)"}


UNNAMED_MEDIA = ("a value the EWF format's documentation does not name: written so by the acquiring tool; whether "
                 "the device was removable or fixed is not recorded here, and the header's model and serial number "
                 "name the device")
# the volume section's media flags (libewf's EWF format documentation, "Media flags")
MEDIA_FLAGS = ((0x02, "a physical device", "a logical one (not a physical device)"),
               (0x04, "FastBloc write blocker used", None), (0x08, "Tableau write blocker used", None))


def media_flags(flags: int) -> str:
    """The EnCase/FTK volume section's media flags in words, as recorded by the acquiring tool; any bit the
    documentation does not name is given as a number (the MCP server's round r1205: with media type 0x11, nothing said
    what the image was of)."""
    said = []
    for bit, on, off in MEDIA_FLAGS:
        if flags & bit:
            said.append(on)
        elif off:
            said.append(off)
    if not flags & 0x0C:
        said.append("no write blocker recorded")
    other = flags & ~0x0F
    if other:
        said.append(f"flags {other:#x} not named by the format's documentation")
    return "; ".join(said)


def media_name(media_type: int) -> str:
    """The media type in words; a value libewf's format documentation does not name is said to be one (the MCP
    server's round r1204: the Data Leakage case's rm#2 showed a bare "0x11"), never given a guessed meaning."""
    known = MEDIA_TYPES.get(media_type)
    if known:
        return known
    return f"media type {media_type:#x} ({UNNAMED_MEDIA})"
HEADER_FIELDS = {"a": "description", "c": "case number", "n": "evidence number", "e": "examiner", "t": "notes",
                 "md": "model", "sn": "serial number", "l": "device label", "av": "acquired with",
                 "ov": "acquired on", "m": "acquired", "u": "system time", "p": "password hash"}


# For an optical disc, md, sn and l are the drive the disc was read in (the Data Leakage case's RM#3, a CD-R: "DVD+-RW
# GT80N", "HL-DT-ST"), not the evidence; a disc has no model of its own.
OPTICAL_FIELDS = {"model": "reading drive's model", "serial number": "reading drive's serial number",
                  "device label": "reading drive's label"}


def for_media(details: dict, media_type: int) -> dict:
    """The header's case details, the drive fields named for what they are on this media."""
    if media_type != 0x03:
        return details
    return {OPTICAL_FIELDS.get(key, key): value for key, value in details.items()}


class EwfError(Exception):
    pass


class EwfReadError(EwfError, OSError):
    """A chunk that cannot be read as stored (short, damaged, failing its checksum): an OSError, so per-file
    readers report it for that file and go on."""


@answered()
def kind_of(fh) -> str | None:
    """'ewf', 'l01' or 'ewf2' from a file's first bytes, or None."""
    try:
        fh.seek(0)
        head = fh.read(8)
    except RemoteError:
        raise                 # the source did not answer: not a "no" (an E01 was opened as a raw disk)
    except OSError:
        return None
    if head == MAGIC:
        return "ewf"
    if head == LOGICAL:
        return "l01"
    if head in EWF2:
        return "ewf2"
    return None


def is_ewf(fh) -> bool:
    return kind_of(fh) is not None


def refusal(fh) -> str | None:
    kind = kind_of(fh)
    if kind == "ewf2":
        try:
            fh.seek(0)
            if fh.read(8) == EWF2[1]:
                return "an EWF2 logical evidence file (Lx01): it holds files, not a disk; not supported yet"
        except OSError:
            pass
    return None


# -- segment file names ------------------------------------------------------------------------------------------

def segment_extension(number: int, first: str = "E") -> str:
    """The extension of segment `number` (1-based): E01..E99, then EAA..EZZ, FAA.. (libewf's naming). `first` keeps
    the case of the first file's extension."""
    if number < 100:
        return f"{first}{number:02d}"
    n = number - 100
    letters = []
    for _ in range(2):
        n, r = divmod(n, 26)
        letters.append(chr(ord("A") + r))
    third = ord(first.upper()) + n
    if third > ord("Z"):
        raise EwfError(f"segment {number} has no file name in the E01 naming")
    name = chr(third) + "".join(reversed(letters))
    return name if first.isupper() else name.lower()


def segment_names(source: str) -> list[str] | None:
    """The file names a set whose first segment is `source` would have, after the first; None if the name is not a
    first segment (X.E01, X.e01; an L01's X.L01; a SMART set's X.s01, whose later segments were not found: the
    engineering review's D-526)."""
    from .parts import _split_name

    _, name = _split_name(source)
    if re.fullmatch(r"(.+)\.[Ee][Xx]01", name):        # EWF2: X.Ex01, X.Ex02, ...
        from .ewf2 import segment_names as ex01_names

        return ex01_names(source)
    m = re.fullmatch(r"(.+)\.([EeLlSs])01", name)      # X.E01, X.E02, ...; X.L01 ...; SMART's X.s01, X.s02, ...
    if not m:
        return None
    last = 99 + (ord("Z") - ord(m[2].upper()) + 1) * 26 * 26    # the naming ends at .ZZZ: fewer after L than after E
    return [f"{m[1]}.{segment_extension(n, m[2])}" for n in range(2, min(last, MAX_SEGMENTS) + 1)]


def discover(source: str, cache_dir=None) -> list[str]:
    """The other segment files of the set `source` starts, found beside it (a local file, or a URL with the same
    query), in order, up to the first name that is missing. EwfDisk then checks each one's segment number and set
    GUID, and that the last one ends the set."""
    from .parts import _exists, sibling

    names = segment_names(source) or []
    found = []
    for name in names:
        path = sibling(source, name)
        if not _exists(path, cache_dir):
            break
        found.append(path)
    return found


# -- sections ----------------------------------------------------------------------------------------------------

@dataclass
class Section:
    kind: str
    offset: int         # of the descriptor, in its segment file
    size: int           # including the descriptor (0 in some writers' done sections)
    next: int

    @property
    def data(self) -> int:
        return self.offset + DESCRIPTOR


def _adler(data: bytes) -> int:
    return zlib.adler32(data) & 0xFFFFFFFF


def _sections(fh, size: int, number: int) -> list[Section]:
    """The section chain of one segment file, every descriptor checked. Ends at 'next' or 'done'."""
    out = []
    at = FILE_HEADER
    while True:
        if len(out) >= MAX_SECTIONS:
            raise EwfError(f"segment {number}: more than {MAX_SECTIONS} sections")
        if at + DESCRIPTOR > size:
            raise EwfError(f"segment {number}: the section chain runs past the end of the file (at {at})"
                           + (f" after a {out[-1].kind} section" if out else ""))
        fh.seek(at)
        raw = fh.read(DESCRIPTOR)
        if len(raw) < DESCRIPTOR:
            raise EwfReadError(f"segment {number}: short read of a section descriptor at {at}")
        stored, = struct.unpack_from("<I", raw, 72)
        if _adler(raw[:72]) != stored:
            raise EwfError(f"segment {number}: the section descriptor at {at} fails its checksum")
        kind = raw[:16].split(b"\0", 1)[0].decode("ascii", "replace")
        nxt, length = struct.unpack_from("<QQ", raw, 16)
        section = Section(kind, at, length, nxt)
        out.append(section)
        if kind in ("next", "done"):
            return out
        if not at < nxt <= size or (length and at + length > size):
            raise EwfError(f"segment {number}: the {kind} section at {at} points outside the file (next {nxt}, "
                           f"size {length})")
        at = nxt


def _read(fh, offset: int, length: int, what: str) -> bytes:
    fh.seek(offset)
    data = fh.read(length)
    if len(data) < length:
        raise EwfReadError(f"short read of the {what} at {offset}")
    return data


def _section_data(fh, section: Section, minimum: int, what: str, limit: int) -> bytes:
    length = (section.size or (section.next - section.offset)) - DESCRIPTOR
    if length < minimum:
        raise EwfError(f"the {what} section at {section.offset} is too small ({length} bytes)")
    return _read(fh, section.data, min(length, limit), f"{what} section")


def _inflate(raw: bytes, limit: int, what: str) -> bytes:
    engine = zlib.decompressobj()
    try:
        out = engine.decompress(raw, limit + 1)
    except zlib.error as exc:
        raise EwfError(f"the {what} does not decompress: {exc}") from None
    if len(out) > limit:
        raise EwfError(f"the {what} decompresses to more than {limit >> 20} MiB; refused")
    if not engine.eof:   # the zlib truncation audit (2026-10-24): case details read from part of the text
        raise EwfError(f"the {what} is cut short: its compressed stream does not end")
    return out


def parse_header(text: str) -> dict:
    """The case details of a header or header2 section: its 'main' category's identifiers and values (lines 3 and
    4 of the text). Times are POSIX seconds (header2, linen) or "YYYY M D h m s" (EnCase's header)."""
    lines = text.replace("\r\n", "\n").split("\n")
    try:
        at = next(i for i, line in enumerate(lines) if line.strip() == "main")
    except StopIteration:
        return {}
    if at + 2 >= len(lines):
        return {}
    keys, values = lines[at + 1].split("\t"), lines[at + 2].split("\t")
    details = {}
    writer = dict(zip((k.strip() for k in keys), (v.strip() for v in values))).get("av", "")
    for key, value in zip(keys, values):
        key, value = key.strip(), value.strip()
        if key not in HEADER_FIELDS or not value or (key == "p" and value == "0"):
            continue
        if key in ("m", "u"):
            value = _header_time(value, writer) or value
        details[HEADER_FIELDS[key]] = value
    return details


FTK_UTC_CHECKED = ("ADI3", "ADI4.2.2.0", "ADI8.3.0.27")     # FTK Imager versions whose E01 header times were checked to be UTC


def _header_time(value: str, writer: str = "") -> str | None:
    """A header time as text with its basis. "YYYY M D h m s" is the acquiring computer's local time as EnCase writes
    it; FTK Imager (av "ADI...") writes UTC there, checked 2026-10-24 on a machine at UTC-7: 3.1.1 (av ADI3: its own
    report 19:52:28, the header 2 52 28), 4.2.2.0 (av ADI4.2.2.0: 20:17:29, the header 3 17 29) and 8.3.0.27 (av
    ADI8.3.0.27: 21:38:41, the header 4 38 40). Another FTK Imager version is shown as UTC too, and says it was not
    checked."""
    try:
        if value.isdigit():
            return bounded.utc(int(value)).strftime("%Y-%m-%d %H:%M:%S UTC")
        parts = [int(p) for p in value.split()]
        if len(parts) == 6:
            when = datetime(*parts).strftime("%Y-%m-%d %H:%M:%S")
            if writer.startswith("ADI"):
                checked = writer in FTK_UTC_CHECKED
                return (f"{when} UTC (FTK Imager writes UTC here, not local time as EnCase does: checked on 3.1.1, "
                        f"4.2.2.0 and 8.3.0.27" + ("" if checked else f"; this one, {writer}, not checked, taken to be the "
                                                              f"same") + ")")
            return f"{when} (acquiring computer's local time)"
    except (ValueError, OverflowError, OSError):
        pass
    return None


@dataclass
class Media:
    media_type: int
    chunk_count: int
    sectors_per_chunk: int
    bytes_per_sector: int
    sector_count: int
    flags: int
    compression: int
    guid: str | None
    flags_recorded: bool = False      # EnCase/FTK's volume section, whose flags are libewf's "media flags"

    @property
    def chunk_size(self) -> int:
        return self.sectors_per_chunk * self.bytes_per_sector


def _media(data: bytes, where: str) -> Media:
    """A volume, disk or data section's media description (the EnCase/FTK 1052-byte form, or SMART's 94 bytes)."""
    if len(data) >= 1052:
        stored, = struct.unpack_from("<I", data, 1048)
        if _adler(data[:1048]) != stored:
            raise EwfError(f"the {where} section fails its checksum")
        media_type = data[0]
        chunks, per_chunk, per_sector, sectors = struct.unpack_from("<IIIQ", data, 4)
        flags, compression = data[36], data[52]
        raw_guid = data[64:80]
        guid = str(uuid.UUID(bytes_le=raw_guid)) if any(raw_guid) else None
    elif len(data) >= 94:
        stored, = struct.unpack_from("<I", data, 90)
        if _adler(data[:90]) != stored:
            raise EwfError(f"the {where} section fails its checksum")
        media_type, flags, compression, guid = 0x01, 0x01, 0, None
        chunks, per_chunk, per_sector, sectors = struct.unpack_from("<IIII", data, 4)
    else:
        raise EwfError(f"the {where} section is too small ({len(data)} bytes)")
    if per_sector not in (512, 1024, 2048, 4096) or not 1 <= per_chunk <= 32768:
        raise EwfError(f"the {where} section declares {per_chunk} sectors of {per_sector} bytes per chunk")
    return Media(media_type, chunks, per_chunk, per_sector, sectors, flags, compression, guid,
                 flags_recorded=len(data) >= 1052)


@dataclass
class Chunk:
    segment: int
    offset: int             # in the segment file
    end: int                # where its stored bytes end (the next chunk, section or end of file)
    compressed: bool


@dataclass
class Evidence:
    """What the image says about itself: shown by `info` and the GUI, checked by `check-image`."""
    segments: int
    media: Media
    details: dict = field(default_factory=dict)
    md5: str | None = None
    sha1: str | None = None
    errors: list[tuple[int, int]] = field(default_factory=list)       # (first sector, count) not read at acquisition
    table_repairs: int = 0          # tables replaced by their table2 copy (the table failed its checksum)


class EwfDisk(io.RawIOBase):
    """The disk inside an EWF-E01 segment set, as a seekable file object. `segments` are open file objects (local
    files or remote disks), in order; `names` say where each came from."""

    def __init__(self, segments: list, names: list[str]):
        if not segments:
            raise EwfError("no segment files")
        self.segments, self.names = segments, names
        media, details, md5, sha1, errors, repairs = None, {}, None, None, UnreadRanges(), 0
        chunks: list[Chunk] = []
        guid = None
        smart = False               # SMART (EWF-S01): no table footers
        magic = None                # the set's: EVF (a disk) or LVF (an L01's files)
        ltree = None
        for index, fh in enumerate(segments):
            number = index + 1
            reason = refusal(fh)
            if reason:
                raise EwfError(reason)
            fh.seek(0, io.SEEK_END)
            size = fh.tell()
            head = _read(fh, 0, FILE_HEADER, "file header")
            magic = magic or head[:8]
            if head[:8] not in (MAGIC, LOGICAL):
                raise EwfError(f"{_short(names[index])} is not an EWF-E01 or L01 segment file")
            if head[:8] != magic:
                raise EwfError(f"{_short(names[index])} is " + ("an L01" if head[:8] == LOGICAL else "an E01")
                               + " segment, the first " + ("an L01" if magic == LOGICAL else "an E01") + " one")
            stored_number, = struct.unpack_from("<H", head, 9)
            if stored_number != number:
                raise EwfError(f"{_short(names[index])} is segment {stored_number} of its set, not {number}: "
                               "a segment is missing or out of order")
            sections = _sections(fh, size, number)
            boundaries = sorted({s.offset for s in sections} | {size})
            pending = []                # chunk offsets of this segment's tables, with their table2 copies
            for i, section in enumerate(sections):
                kind = section.kind
                if kind in ("header2", "header") and not details:
                    raw = _section_data(fh, section, 1, kind, MAX_HEADER)
                    text = _inflate(raw, MAX_HEADER, f"{kind} section")
                    if kind == "header2":
                        text = text.decode("utf-16", "replace")
                    else:
                        text = text.decode("latin-1")
                    details = parse_header(text)
                elif kind in ("volume", "disk", "data"):
                    data = _section_data(fh, section, 94, kind, 1052)
                    smart = smart or len(data) < 1052          # SMART's (EWF-S01) 94-byte form
                    found = _media(data, kind)
                    if media is None:
                        media = found
                    elif found.guid and media.guid and found.guid != media.guid:
                        raise EwfError(f"{_short(names[index])} belongs to another image (set GUID {found.guid}, "
                                       f"not {media.guid})")
                    elif media.guid and not found.guid:
                        # The writer records a set GUID in every segment (EnCase, libewf): one with none is not
                        # shown to be of this set (black-box finding 4: an FTK E02 was taken into an EnCase set)
                        raise EwfError(f"{_short(names[index])} carries no set GUID, where the set's first segment "
                                       f"records {media.guid}: it is not shown to belong to this image")
                    guid = guid or found.guid
                elif kind in ("table", "table2"):
                    pending.append((kind, section))
                elif kind == "error2":
                    _error2(fh, section, errors)     # a set can have one in several segments
                elif kind == "ltree" and magic == LOGICAL:
                    if ltree is not None:
                        raise EwfError("the L01 has two ltree sections")
                    from .l01 import MAX_LTREE, LTREE_HEADER

                    ltree = _section_data(fh, section, LTREE_HEADER, kind, MAX_LTREE + LTREE_HEADER)
                elif kind == "digest":
                    data = _section_data(fh, section, 80, kind, 80)
                    if _adler(data[:76]) == struct.unpack_from("<I", data, 76)[0]:
                        md5 = data[:16].hex() if any(data[:16]) else md5
                        sha1 = data[16:36].hex() if any(data[16:36]) else sha1
                elif kind == "hash":
                    data = _section_data(fh, section, 36, kind, 36)
                    if _adler(data[:32]) == struct.unpack_from("<I", data, 32)[0] and any(data[:16]):
                        md5 = md5 or data[:16].hex()
            if media is None:
                raise EwfError("no volume section: not a disk image this reader understands")
            found, fixed = _tables(fh, pending, number, size, boundaries, smart)
            chunks.extend(found)
            repairs += fixed
            if sections[-1].kind == "done":
                if index != len(segments) - 1:
                    raise EwfError(f"segment {number} ends the set, but {len(segments) - number} more were given")
                break
        else:
            raise EwfError(f"the last segment given ({_short(names[-1])}) is not the end of the set: segment "
                           f"{len(segments) + 1} is missing")
        self.chunk_size = media.chunk_size
        if self.chunk_size > MAX_CHUNK:
            raise EwfError(f"chunks of {self.chunk_size} bytes are larger than the format allows")
        self.size = media.sector_count * media.bytes_per_sector
        text = None
        if magic == LOGICAL:
            # EnCase 7's L01 volume section declares 524160 sectors whatever it holds (and no chunk count): the media
            # data's size is the ltree's own total ("tb" in its rec category), within the chunks the tables list
            from .l01 import categories, ltree_text

            if ltree is None:
                raise EwfError("an L01 with no ltree section: which bytes are which file is not recorded")
            text = ltree_text(ltree)
            rec = categories(text).get("rec", [])
            total = dict(zip(rec[0].split("\t"), rec[1].split("\t"))).get("tb", "").strip() if len(rec) >= 2 else ""
            if not total.isdigit():
                raise EwfError("the L01's ltree does not record the size of its data (rec tb)")
            self.size = int(total)
            if self.size > len(chunks) * self.chunk_size:
                raise EwfError(f"the L01's ltree records {self.size} bytes of data; its tables list "
                               f"{len(chunks)} chunks of {self.chunk_size}")
        needed = -(-self.size // self.chunk_size)
        if len(chunks) < needed:
            raise EwfError(f"the tables list {len(chunks)} chunks; the media needs {needed}")
        self.chunks = chunks[:needed]
        self.smart = smart
        self.logical = magic == LOGICAL
        errors = sorted(errors.found)
        self.evidence = Evidence(len(segments), media, for_media(details, media.media_type), md5, sha1, errors,
                                 repairs)
        self._error_starts = [first for first, _ in errors]
        self._cache: OrderedDict[int, bytes] = OrderedDict()
        self._cached = 0
        self._lock = threading.Lock()
        # each segment file has one position, and the GUI reads from several threads: a lock per segment, taken only
        # for a file that cannot read at an offset by itself (a remote one can, so one slow request holds up no other
        # read: the cdexp MCP server's round r1109, where hive reads sent together all waited 600 s behind one)
        self._io_locks = [threading.Lock() for _ in segments]
        self.pos = 0
        self.cache_path = getattr(segments[0], "cache_path", None)
        self.allocated = None
        self.l01 = None             # an L01's (root name, entries, rec values): l01.entries
        if text is not None:
            from .l01 import entries

            self.l01 = entries(text, self.size)

    @property
    def stats(self):
        return getattr(self.segments[0], "stats", None)

    def describe(self) -> str:
        e = self.evidence
        kind = "SMART image (EWF-S01" if getattr(self, "smart", False) else \
            "EnCase logical evidence file (L01" if getattr(self, "logical", False) else "EnCase image (EWF-E01"
        parts = [f"{kind}, {e.segments} segment file{'s' if e.segments > 1 else ''}",
                 media_name(e.media.media_type)]
        for key in ("case number", "evidence number", "examiner", "acquired"):
            if key in e.details:
                parts.append(f"{key} {e.details[key]!r}" if key != "acquired" else f"acquired {e.details[key]}")
        return "; ".join(parts) + ")"

    # -- reading ------------------------------------------------------------------------------------

    def _segment_read(self, segment: int, offset: int, length: int, what: str) -> bytes:
        fh = self.segments[segment]
        if hasattr(fh, "pread"):
            data = fh.pread(length, offset)
            if len(data) < length:
                raise EwfReadError(f"short read of the {what} at {offset}")
            return data
        with self._io_locks[segment]:
            return _read(fh, offset, length, what)

    def pread(self, n: int, offset: int) -> bytes:
        """`n` bytes of the media at `offset`, without the image's position, from any thread."""
        n = max(0, min(n, self.size - offset))
        out = bytearray()
        while len(out) < n:
            i, inside = divmod(offset + len(out), self.chunk_size)
            data = self.chunk_data(i)[inside:inside + n - len(out)]
            if not data:
                break
            out += data
        neverread.note(self, offset, len(out))
        return bytes(out)

    def chunk_data(self, i: int) -> bytes:
        """Chunk `i` as stored, its checksum checked; the last chunk cut to the media's size."""
        with self._lock:
            data = self._cache.get(i)
            if data is not None:
                self._cache.move_to_end(i)
                neverread.again(self, i)
                return data
        c = self.chunks[i]
        want = min(self.chunk_size, self.size - i * self.chunk_size)
        stored = c.end - c.offset
        where = f"chunk {i} (segment {c.segment + 1}, offset {c.offset})"
        if c.compressed:
            if stored > self.chunk_size + (1 << 16) + 64:   # deflate's worst case for a chunk, plus zlib's framing
                raise EwfReadError(f"{where}: {stored} compressed bytes for a {self.chunk_size}-byte chunk")
            with neverread.making(self, i):
                raw = self._segment_read(c.segment, c.offset, stored, where)
            engine = zlib.decompressobj()
            try:
                data = engine.decompress(raw, self.chunk_size)
            except zlib.error as exc:
                raise EwfReadError(f"{where} does not decompress: {exc}") from None
            if not engine.eof:
                raise EwfReadError(f"{where}: the compressed data is cut short or longer than a chunk")
        else:
            if stored < want + 4:
                raise EwfReadError(f"{where}: {stored} bytes stored for {want} bytes and a checksum")
            with neverread.making(self, i):
                raw = self._segment_read(c.segment, c.offset, want + 4, where)
            data = raw[:want]
            if _adler(data) != struct.unpack_from("<I", raw, want)[0]:
                raise EwfReadError(f"{where} fails its Adler-32 checksum: damaged")
        if len(data) < want:
            raise EwfReadError(f"{where} holds {len(data)} bytes, not {want}")
        data = data[:want]
        with self._lock:
            if i not in self._cache:
                self._cache[i] = data
                self._cached += len(data)
                while self._cached > CACHE_BYTES and len(self._cache) > 1:
                    _, old = self._cache.popitem(last=False)
                    self._cached -= len(old)
        return data

    def prefetch_ranges(self, ranges, progress=None) -> int:
        """Fetch the stored chunks behind disk ranges, per segment file, in one batch each."""
        wanted = set()
        for offset, length in ranges:
            first = max(0, offset) // self.chunk_size
            last = min(self.size - 1, offset + max(length, 1) - 1) // self.chunk_size
            wanted.update(range(first, min(last, len(self.chunks) - 1) + 1))
        total = 0
        for segment, fh in enumerate(self.segments):
            raw = [(c.offset, c.end - c.offset) for i in sorted(wanted)
                   if (c := self.chunks[i]).segment == segment and c.end > c.offset]   # not EWF2's pattern fills
            if raw and hasattr(fh, "prefetch_ranges"):
                total += fh.prefetch_ranges(raw, progress) or 0
        return total

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        self.pos = seeking.position(self.pos, self.size, offset, whence)
        return self.pos

    def readinto(self, buffer):
        want = min(len(buffer), max(0, self.size - self.pos))
        done = 0
        while done < want:
            position = self.pos + done
            i, inside = divmod(position, self.chunk_size)
            data = self.chunk_data(i)
            n = min(want - done, len(data) - inside)
            buffer[done:done + n] = data[inside:inside + n]
            done += n
        neverread.note(self, self.pos, done)
        self.pos += done
        return done

    def unread_sectors(self, offset: int, length: int) -> list[tuple[int, int]]:
        """The (first sector, count) ranges in [offset, offset + length) the acquisition could not read."""
        sector = self.evidence.media.bytes_per_sector
        first, last = offset // sector, (offset + length - 1) // sector
        out = []
        for start, count in self.evidence.errors:
            if start <= last and start + count > first:
                out.append((start, count))
        return out

    def close(self):
        for fh in self.segments:
            try:
                fh.close()
            except Exception:
                pass
        super().close()


def _short(name: str) -> str:
    return file_name(name)


class UnreadRanges:
    """The ranges of sectors that a set's error sections list. They are sorted once, after the last section: sorted again
    after each, a small file with one long list and many short ones took minutes to open (the Daybreak review,
    2026-12-25). The limit is on what the sections list, one range listed twice counted twice, and is asked before a
    section's entries are read: sections of an Ex01 can name the same bytes."""

    def __init__(self):
        self.listed, self.found = 0, set()

    def room(self, count: int) -> None:
        self.listed += count
        if self.listed > MAX_UNREAD_RANGES:
            raise EwfError(f"its error sections list more than {MAX_UNREAD_RANGES} ranges that could not be read when it "
                           "was acquired: not read")


def _error2(fh, section: Section, unread: UnreadRanges) -> None:
    data = _section_data(fh, section, 520, "error2", 520)
    count, = struct.unpack_from("<I", data, 0)
    if _adler(data[:516]) != struct.unpack_from("<I", data, 516)[0]:
        raise EwfError("the error2 section's header fails its checksum")
    length = (section.size or (section.next - section.offset)) - DESCRIPTOR - 520
    if count * 8 + 4 > length or count > MAX_UNREAD_RANGES:
        raise EwfError(f"the error2 section lists {count} ranges in {length} bytes")
    unread.room(count)
    entries = _read(fh, section.data + 520, count * 8 + 4, "error2 entries")
    if _adler(entries[:-4]) != struct.unpack_from("<I", entries, count * 8)[0]:
        raise EwfError("the error2 section's entries fail their checksum")
    unread.found.update(struct.unpack_from("<II", entries, 8 * n) for n in range(count))


def _table(fh, section: Section, number: int, smart: bool = False) -> tuple[int, list[int]] | str:
    """(base offset, chunk offsets with the compressed bit) of a table or table2 section, or why it is unusable.
    SMART's (EWF-S01) tables have no footer: the chunks follow the entries in the same section (checked against FTK
    Imager 3.1.1's --s01, whose four bytes there are zeros, then padding, then the first chunk)."""
    length = (section.size or (section.next - section.offset)) - DESCRIPTOR
    if length < 24:
        return f"too small ({length} bytes)"
    head = _read(fh, section.data, 24, f"{section.kind} header")
    count, = struct.unpack_from("<I", head, 0)
    base, = struct.unpack_from("<Q", head, 8)
    if _adler(head[:20]) != struct.unpack_from("<I", head, 20)[0]:
        return "its header fails its checksum"
    if count * 4 > length - 24:
        return f"lists {count} chunks in {length} bytes"
    raw = _read(fh, section.data + 24, count * 4, f"{section.kind} entries")
    if not smart and length - 24 >= count * 4 + 4:     # EnCase 1 had no footer; every later writer has one
        footer = _read(fh, section.data + 24 + count * 4, 4, f"{section.kind} footer")
        if _adler(raw) != struct.unpack_from("<I", footer)[0]:
            return "its entries fail their checksum"
    return base, list(struct.unpack_from(f"<{count}I", raw))


def _tables(fh, pending: list, number: int, size: int, boundaries: list[int],
            smart: bool = False) -> tuple[list[Chunk], int]:
    """The chunks a segment's tables list: each table, or its table2 copy when the table is damaged."""
    chunks, repairs = [], 0
    i = 0
    while i < len(pending):
        kind, section = pending[i]
        copy = pending[i + 1][1] if i + 1 < len(pending) and pending[i + 1][0] == "table2" and kind == "table" else None
        parsed = _table(fh, section, number, smart)
        if isinstance(parsed, str):
            why = parsed
            parsed = _table(fh, copy, number, smart) if copy is not None else why
            if isinstance(parsed, str):
                raise EwfError(f"segment {number}: the {kind} section at {section.offset} {why}"
                               + (f", and so does its table2 copy ({parsed})" if copy is not None else ""))
            repairs += 1
        i += 2 if copy is not None else 1
        base, entries = parsed
        offsets = [base + (e & 0x7FFFFFFF) for e in entries]
        ends = sorted(set(boundaries) | set(offsets))
        for raw, offset in zip(entries, offsets):
            if offset < FILE_HEADER or offset >= size:
                raise EwfError(f"segment {number}: a chunk offset ({offset}) is outside the file")
            end = ends[bisect_right(ends, offset)] if bisect_right(ends, offset) < len(ends) else size
            chunks.append(Chunk(number - 1, offset, end, bool(raw & 0x80000000)))
    return chunks, repairs
