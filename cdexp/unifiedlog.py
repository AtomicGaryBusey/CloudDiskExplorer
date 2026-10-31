"""macOS unified logs (macOS 10.12 and later): /private/var/db/diagnostics (Persist, Special, Signpost, HighVolume:
.tracev3 files; timesync: the boot and clock records that turn their Mach times into wall clock) with
/private/var/db/uuidtext (each binary's format strings, and dsc: the shared cache's).

The layouts follow Joachim Metz's "Apple Unified Logging and Activity Tracing formats" (libyal dtformats) and Mandiant's
macos-UnifiedLogs, read as documentation (no code copied), and are checked against `log show` reading a .logarchive
that macOS 27.0.1 itself collected (`log collect`) from the same files.

A tracev3 file is a run of 8-byte aligned chunks (tag u32, subtag u32, size u64, data): a header (0x1000), then for
each catalog (0x600b) the chunksets (0x600d) that follow it, each LZ4-compressed ("bv41" blocks) and holding firehose
(0x6001), oversize (0x6002), statedump (0x6003) and simpledump (0x6004) chunks. macOS 27 compresses chunksets with
LZBITMAP version 12 instead ("ZBM\x0c"; lzbitmapfix.py), every one of a macOS 27.0.1 VM's. A firehose chunk is one process's
tracepoints: each a record type (activity, trace, log, signpost, loss), its log type, flags saying which optional
fields follow, the format string's offset, the thread, a time delta from the chunk's base time, and the values.
"""

from __future__ import annotations

import struct
import uuid as uuidlib
from dataclasses import dataclass, field

HEADER, FIREHOSE, OVERSIZE, STATEDUMP, SIMPLEDUMP, CATALOG, CHUNKSET = 0x1000, 0x6001, 0x6002, 0x6003, 0x6004, 0x600B, \
    0x600D
MAX_CHUNK = 64 << 20
MAX_DECOMPRESSED = 256 << 20


class LogError(ValueError):
    pass


def _uuid(raw: bytes) -> str:
    return str(uuidlib.UUID(bytes=bytes(raw))).upper()


def chunks(data, start: int = 0, end: int | None = None):
    """(tag, subtag, data offset, data size) of each chunk from `start`."""
    end = len(data) if end is None else end
    at = start
    while at + 16 <= end:
        tag, subtag, size = struct.unpack_from("<IIQ", data, at)
        if size > MAX_CHUNK or at + 16 + size > end:
            raise LogError(f"a chunk at {at} (tag {tag:#x}) of {size} bytes runs past the end")
        yield tag, subtag, at + 16, size
        at += 16 + size
        at += -at % 8


# -- the header -------------------------------------------------------------------------------------

@dataclass
class Header:
    numerator: int
    denominator: int
    start_time: int             # Mach continuous time
    wall_seconds: int
    tz_minutes: int
    dst: int
    boot_uuid: str
    logd_pid: int
    timezone: str
    build: str
    hardware: str


def read_header(data, at: int, size: int) -> Header:
    if size < 208:
        raise LogError("the header chunk is short")
    numerator, denominator, start, wall, _, _, tz, dst = struct.unpack_from("<IIQiIIiI", data, at)
    base = at - 16
    build = bytes(data[base + 72 + 16:base + 72 + 32]).split(b"\0")[0].decode("ascii", "replace")
    hardware = bytes(data[base + 72 + 32:base + 72 + 64]).split(b"\0")[0].decode("ascii", "replace")
    boot = _uuid(data[base + 136 + 8:base + 136 + 24])
    pid, = struct.unpack_from("<I", data, base + 136 + 24)
    zone = bytes(data[base + 168 + 8:base + 168 + 56]).split(b"\0")[0].decode("utf-8", "replace")
    return Header(numerator, denominator or 1, start, wall, tz, dst, boot, pid, zone, build, hardware)


# -- catalogs ---------------------------------------------------------------------------------------

@dataclass
class Process:
    main_uuid: str | None
    dsc_uuid: str | None
    proc_id: tuple[int, int]
    pid: int
    euid: int
    images: list = field(default_factory=list)           # [(load address, size, uuid)]
    subsystems: dict = field(default_factory=dict)       # id -> (subsystem, category)


@dataclass
class Catalog:
    uuids: list
    processes: dict             # (first, second proc_id) -> Process


def _cstring(blob: bytes, offset: int) -> str:
    end = blob.find(b"\0", offset)
    return blob[offset:end if end >= 0 else len(blob)].decode("utf-8", "replace")


def read_catalog(data, at: int, size: int) -> Catalog:
    raw = bytes(data[at:at + size])
    if len(raw) < 24:
        raise LogError("the catalog is short")
    strings_at, procs_at, proc_count, subchunks_at, _subchunk_count = struct.unpack_from("<HHHHH", raw, 0)
    base = 24                                    # the UUID array
    count = strings_at // 16
    uuids = [_uuid(raw[base + 16 * k:base + 16 * k + 16]) for k in range(count)]
    strings = raw[base + strings_at:base + procs_at]
    processes = {}
    pos = base + procs_at
    for _ in range(proc_count):
        if pos + 40 > len(raw):
            raise LogError("a catalog's process entries run past it")
        # index, ?, main UUID index, dsc UUID index, proc_id (u64, u32), pid, euid, ?, image count, ?
        _index, _, main, dsc, first, second, pid, euid, _, image_count, _ = struct.unpack_from("<HHHHQIIIIII", raw, pos)
        pos += 40
        images = []
        for _ in range(image_count):
            size_, _u, index, low, high = struct.unpack_from("<IIHIH", raw, pos)
            images.append(((high << 32) | low, size_, uuids[index] if index < len(uuids) else None))
            pos += 16
        sub_count, = struct.unpack_from("<I", raw, pos)
        pos += 8
        subsystems = {}
        for _ in range(sub_count):
            ident, sub_off, cat_off = struct.unpack_from("<HHH", raw, pos)
            subsystems[ident] = (_cstring(strings, sub_off), _cstring(strings, cat_off))
            pos += 6
        pos += -(pos - base) % 8
        processes[(first, second)] = Process(uuids[main] if main < len(uuids) else None,
                                             uuids[dsc] if dsc != 0xFFFF and dsc < len(uuids) else None,
                                             (first, second), pid, euid, images, subsystems)
    return Catalog(uuids, processes)


# -- chunksets ------------------------------------------------------------------------------------

def decompress(data, at: int, size: int) -> bytes:
    """A chunkset's contents: its LZ4 blocks ("bv41"), stored blocks ("bv4-"), up to "bv4$"."""
    from dissect.util.compression import lz4

    if bytes(data[at:at + 3]) == b"ZBM":          # macOS 27: LZBITMAP (version 12), not LZ4
        from .lzbitmapfix import decompress as lzbitmap

        try:
            return lzbitmap(bytes(data[at:at + size]), max_size=MAX_DECOMPRESSED)
        except ValueError as exc:
            raise LogError(f"a chunkset: {exc}") from None
    out = bytearray()
    pos, end = at, at + size
    while pos + 4 <= end:
        magic = bytes(data[pos:pos + 4])
        if magic == b"bv4$":
            break
        if magic == b"bv41":
            plain, packed = struct.unpack_from("<II", data, pos + 4)
            if len(out) + plain > MAX_DECOMPRESSED:      # refused before it is decoded
                raise LogError("a chunkset decompresses to more than it may")
            block = bytes(data[pos + 12:pos + 12 + packed])
            out += lz4.decompress(block, plain)
            pos += 12 + packed
        elif magic == b"bv4-":
            plain, = struct.unpack_from("<I", data, pos + 4)
            if len(out) + plain > MAX_DECOMPRESSED:
                raise LogError("a chunkset decompresses to more than it may")
            out += data[pos + 8:pos + 8 + plain]
            pos += 8 + plain
        else:
            raise LogError(f"an unknown block {magic!r} in a chunkset")
        if len(out) > MAX_DECOMPRESSED:
            raise LogError("a chunkset decompresses to more than it may")
    return bytes(out)


# -- firehose -----------------------------------------------------------------------------------------

RECORD_TYPES = {2: "activity", 3: "trace", 4: "log", 6: "signpost", 7: "loss"}


@dataclass
class Tracepoint:
    kind: str
    log_type: int
    flags: int
    format_ref: int
    thread: int
    time: int                   # Mach continuous time
    data: bytes
    proc_id: tuple[int, int]
    stream: int
    private: bytes = b""        # the chunk's private data, which begins at virtual offset private_at
    private_at: int = 4096


def firehose(chunk: bytes, offset: int = 0):
    """The tracepoints of a firehose chunk (its data, after the 16-byte chunk preamble)."""
    first, second, _ttl, _collapsed, _, public_size, private_at, _, stream, _, base = \
        struct.unpack_from("<QIBBHHHHBBQ", chunk, offset)
    pos, end = offset + 32, offset + 16 + public_size
    end = min(end, len(chunk))
    private = b""
    if private_at < 4096:                       # the chunk's last 4096 - private_at bytes
        private = chunk[max(len(chunk) - (4096 - private_at), 0):]
    while pos + 24 <= end:
        kind, log_type, flags, ref, thread = struct.unpack_from("<BBHIQ", chunk, pos)
        delta_low, delta_high, size = struct.unpack_from("<IHH", chunk, pos + 16)
        if kind == 0:
            break
        body = chunk[pos + 24:pos + 24 + size]
        yield Tracepoint(RECORD_TYPES.get(kind, f"type {kind}"), log_type, flags, ref, thread,
                         base + ((delta_high << 32) | delta_low), body, (first, second), stream, private, private_at)
        pos += 24 + size
        pos += -pos % 8


def walk(data):
    """(header, catalog, tag, chunk bytes) of every chunk inside a tracev3 file's chunksets, with the catalog that
    precedes them."""
    header = catalog = None
    for tag, _subtag, at, size in chunks(data):
        if tag == HEADER:
            header = read_header(data, at, size)
        elif tag == CATALOG:
            catalog = read_catalog(data, at, size)
        elif tag == CHUNKSET:
            inner = decompress(data, at, size)
            for t, _s, a, n in chunks(inner):
                yield header, catalog, t, inner[a - 16:a + n]


# -- timesync: Mach continuous time to wall clock ---------------------------------------------------------

@dataclass
class Boot:
    uuid: str
    numerator: int
    denominator: int
    wall: int                   # ns since 1970 at boot (0 where not recorded)
    tz_minutes: int
    syncs: list = field(default_factory=list)            # [(continuous time, wall ns)] in order


def read_timesync(data: bytes, boots: dict) -> None:
    """Add a timesync file's boot records (b0 bb) and their sync records (Ts) to `boots` (boot UUID -> Boot)."""
    pos, boot = 0, None
    while pos + 4 <= len(data):
        signature, size = struct.unpack_from("<HH", data, pos)
        if signature == 0xBBB0 and size == 48 and pos + 48 <= len(data):
            raw_uuid = data[pos + 8:pos + 24]
            numerator, denominator, wall, tz, _dst = struct.unpack_from("<IIQiI", data, pos + 24)
            key = _uuid(raw_uuid)
            boot = boots.setdefault(key, Boot(key, numerator, denominator or 1, wall, tz))
        elif signature == 0x7354 and size == 32 and pos + 32 <= len(data):
            kernel, wall = struct.unpack_from("<QQ", data, pos + 8)
            if boot is not None:
                boot.syncs.append((kernel, wall))
        else:
            raise LogError(f"timesync: an unknown record {signature:#06x} at {pos}")
        pos += size


def wall_ns(boots: dict, boot_uuid: str, continuous: int) -> int | None:
    """The wall clock (ns since 1970, UTC) of a Mach continuous time of a boot: from the last sync record at or before
    it, the ticks since then scaled by the boot's timebase."""
    boot = boots.get(boot_uuid)
    if boot is None or not boot.syncs:
        return None
    import bisect

    if not getattr(boot, "_sorted", False):
        boot.syncs.sort()
        boot._sorted = True
    k = bisect.bisect_right(boot.syncs, (continuous, float("inf"))) - 1
    kernel, wall = boot.syncs[max(k, 0)]
    return wall + (continuous - kernel) * boot.numerator // boot.denominator


# -- format strings: uuidtext (a binary's) and dsc (the shared cache's) -------------------------------------

@dataclass
class UuidText:
    entries: list               # [(range start, size, offset in data)]
    data: bytes
    path: str

    def string(self, offset: int) -> str | None:
        for start, size, at in self.entries:
            if start <= offset < start + size:
                return _cstring(self.data, at + offset - start)
        return None


def read_uuidtext(raw: bytes) -> UuidText:
    if raw[:4] != b"\x99\x88\x77\x66" or len(raw) < 16:
        raise LogError("not a uuidtext file")
    count, = struct.unpack_from("<I", raw, 12)
    if 16 + 8 * count > len(raw):
        raise LogError("a uuidtext file's entries run past it")
    entries, at = [], 0
    for k in range(count):
        start, size = struct.unpack_from("<II", raw, 16 + 8 * k)
        entries.append((start, size, at))
        at += size
    data = raw[16 + 8 * count:]
    return UuidText(entries, data, _cstring(data, at))


@dataclass
class SharedCache:
    ranges: list                # [(range offset, size, file offset, uuid index)] by range offset
    images: list                # [(uuid, path)]
    raw: bytes

    def lookup(self, offset: int):
        """(format string, image UUID, image path) of a shared-cache offset, or None."""
        import bisect

        k = bisect.bisect_right(self._starts, offset) - 1
        if k < 0:
            return None
        start, size, at, index = self.ranges[k]
        if not start <= offset < start + size:
            return None
        image = self.images[index] if index < len(self.images) else (None, None)
        return _cstring(self.raw, at + offset - start), image[0], image[1]

    def __post_init__(self):
        self.ranges.sort()
        self._starts = [r[0] for r in self.ranges]


def read_dsc(raw: bytes) -> SharedCache:
    if raw[:4] != b"hcsd" or len(raw) < 16:
        raise LogError("not a shared-cache strings (dsc) file")
    major, _minor, range_count, uuid_count = struct.unpack_from("<HHII", raw, 4)
    pos, ranges, images = 16, [], []
    for _ in range(range_count):
        if major >= 2:
            offset, at, size, index = struct.unpack_from("<QIIQ", raw, pos)
            pos += 24
        else:
            index, offset, at, size = struct.unpack_from("<IIII", raw, pos)
            pos += 16
        ranges.append((offset, size, at, index))
    for _ in range(uuid_count):
        if major >= 2:
            _text_offset, _text_size = struct.unpack_from("<QI", raw, pos)
            image = raw[pos + 12:pos + 28]
            path_at, = struct.unpack_from("<I", raw, pos + 28)
            pos += 32
        else:
            image = raw[pos + 8:pos + 24]
            path_at, = struct.unpack_from("<I", raw, pos + 24)
            pos += 28
        images.append((_uuid(image), _cstring(raw, path_at)))
    return SharedCache(ranges, images, raw)


# -- log records -------------------------------------------------------------------------------------------

LOG_TYPES = {0x00: "Default", 0x01: "Info", 0x02: "Debug", 0x10: "Error", 0x11: "Fault"}


@dataclass
class Located:
    """Where a record's format string is: kind (main_exe, shared_cache, absolute, uuid_relative), its offset, and the
    UUID for uuid_relative or the catalog index for absolute."""
    kind: str
    offset: int
    dynamic: bool
    uuid: str | None = None
    alt_index: int | None = None


def _locate(flags: int, ref: int, body: bytes, pos: int) -> tuple[Located, int]:
    """The format string's location from the flags, reading the extra fields that follow (Mandiant's flags.rs)."""
    large_offset = large_cache = 0
    mask = flags & 0xE
    if mask == 0xC:
        if flags & 0x20:
            large_offset, = struct.unpack_from("<H", body, pos)
            pos += 2
        large_cache, = struct.unpack_from("<H", body, pos)
        pos += 2
        kind = "shared_cache"
    elif mask == 0x8:
        kind, alt = "absolute", None
        if not flags & 0x2:
            alt, = struct.unpack_from("<H", body, pos)
            pos += 2
        return Located(kind, ref, bool(ref & 0x80000000), alt_index=alt), pos
    elif mask == 0x2:
        kind = "main_exe"
    elif mask == 0x4:
        kind = "shared_cache"
        if flags & 0x20:
            large_offset, = struct.unpack_from("<H", body, pos)
            pos += 2
    elif mask == 0xA:
        uuid = _uuid(body[pos:pos + 16])
        return Located("uuid_relative", ref, bool(ref & 0x80000000), uuid=uuid), pos + 16
    else:
        raise LogError(f"format string location {mask:#x} not known")
    offset = ref
    if large_cache:
        offset = (large_cache // 2 << 32) + ref if not (large_offset and large_offset > large_cache) else \
            (large_offset << 31) + ref
    elif large_offset:
        offset = (large_offset << 31) + (ref & 0x7FFFFFFF) if kind == "shared_cache" else (large_offset << 31) + ref
    return Located(kind, offset, bool(ref & 0x80000000)), pos


@dataclass
class LogRecord:
    located: Located
    activity: int | None
    private_range: tuple | None
    subsystem: int | None
    ttl: int | None
    oversize_ref: int | None
    items: bytes                # the data item count, items and values, from here
    persona: int | None = None
    pc: int = 0


def log_record(tp: Tracepoint) -> LogRecord:
    """A log (or signpost) tracepoint's fields (Mandiant's nonactivity.rs order)."""
    body, flags, pos = tp.data, tp.flags, 0
    activity = persona = private = subsystem = ttl = oversize = None
    if flags & 0x1:
        activity, _sentinel = struct.unpack_from("<II", body, pos)
        pos += 8
    if flags & 0x40:
        persona, = struct.unpack_from("<I", body, pos)
        pos += 4
    if flags & 0x100:
        private = struct.unpack_from("<HH", body, pos)
        pos += 4
    pc, = struct.unpack_from("<I", body, pos)
    pos += 4
    located, pos = _locate(flags, tp.format_ref, body, pos)
    if flags & 0x200:
        subsystem, = struct.unpack_from("<H", body, pos)
        pos += 2
    if flags & 0x400:
        ttl = body[pos]
        pos += 1
    if flags & 0x800:
        oversize, = struct.unpack_from("<I", body, pos)
        pos += 4
    return LogRecord(located, activity, private, subsystem, ttl, oversize, body[pos:], persona, pc)


class Strings:
    """The format strings of uuidtext and dsc files, read through `read(relative path) -> bytes | None` (paths as
    under /private/var/db/uuidtext: "AB/CDEF...", "dsc/UUID") and kept once read."""

    def __init__(self, read):
        self._read, self._texts, self._caches = read, {}, {}
        self.missing: set = set()

    def uuidtext(self, uuid: str | None) -> UuidText | None:
        if not uuid:
            return None
        if uuid not in self._texts:
            flat = uuid.replace("-", "")
            raw = self._read(f"{flat[:2]}/{flat[2:]}")
            try:
                self._texts[uuid] = read_uuidtext(raw) if raw else None
            except LogError:
                self._texts[uuid] = None
            if self._texts[uuid] is None:
                self.missing.add(f"uuidtext {uuid}")
        return self._texts[uuid]

    def dsc(self, uuid: str | None) -> SharedCache | None:
        if not uuid:
            return None
        if uuid not in self._caches:
            raw = self._read(f"dsc/{uuid.replace('-', '')}")
            try:
                self._caches[uuid] = read_dsc(raw) if raw else None
            except LogError:
                self._caches[uuid] = None
            if self._caches[uuid] is None:
                self.missing.add(f"dsc {uuid}")
        return self._caches[uuid]

    def process_path(self, process: Process | None) -> str | None:
        text = self.uuidtext(process.main_uuid) if process else None
        return text.path if text else None

    def resolve(self, record: LogRecord, process: Process | None):
        """(format string, sender image UUID, sender image path) of a log record; the format None where its file is
        not there, "%s" for a dynamic one (its text is the first value)."""
        loc = record.located
        if process is None:
            return None, None, None
        if loc.kind == "shared_cache":
            cache = self.dsc(process.dsc_uuid)
            found = cache.lookup(loc.offset) if cache else None
            if loc.dynamic:
                return "%s", (found or (None, None, None))[1], (found or (None, None, None))[2]
            return found if found else (None, None, None)
        if loc.kind == "absolute":
            address = ((loc.alt_index or 0) << 32) + record.pc
            image = next((u for load, size, u in process.images if load <= address <= load + size), None)
        elif loc.kind == "uuid_relative":
            image = loc.uuid
        else:
            image = process.main_uuid
        text = self.uuidtext(image)
        if text is None:
            return None, image, None
        return ("%s" if loc.dynamic else text.string(loc.offset)), image, text.path


# -- values ------------------------------------------------------------------------------------------------

NUMBER_ITEMS = {0x00, 0x02}
PRECISION_ITEMS = {0x10, 0x12}
PRIVATE_ITEMS = {0x01, 0x21, 0x25, 0x31, 0x35, 0x41, 0x45, 0x81, 0x85, 0xF1}
RANGE_ITEMS = {0x05, 0x20, 0x21, 0x22, 0x25, 0x30, 0x31, 0x32, 0x35, 0x40, 0x41, 0x42, 0x45, 0x81, 0x85, 0xF1, 0xF2}


@dataclass
class Item:
    kind: int                   # the item's type byte
    value: object               # int for a number; bytes for a value read; None for one not given (private)
    private: bool = False
    size: int = 0


def private_bytes(rec: LogRecord, tp: Tracepoint) -> bytes:
    """A record's private data: its range (virtual offsets, as the chunk's) within the chunk's private data."""
    if not rec.private_range or not tp.private:
        return b""
    start, size = rec.private_range
    at = start - tp.private_at
    return tp.private[at:at + size] if at >= 0 else b""


def items(rec: LogRecord, private_data: bytes = b"") -> tuple[list[Item], list]:
    """The values of a log record (its items, then the values area, then the backtrace if any)."""
    try:
        return _items(rec, private_data)
    except (struct.error, IndexError) as exc:
        raise LogError(f"a record's values cannot be read: {exc}") from None


def _items(rec: LogRecord, private_data: bytes = b"") -> tuple[list[Item], list]:
    raw = rec.items
    if len(raw) < 2:
        return [], []
    count = raw[1]
    pos, heads = 2, []
    for _ in range(count):
        if pos + 2 > len(raw):
            raise LogError("a record's items run past it")
        kind, size = raw[pos], raw[pos + 1]
        pos += 2
        if kind in NUMBER_ITEMS or kind in PRECISION_ITEMS:
            heads.append((kind, raw[pos:pos + size], None))
            pos += size
        elif kind in RANGE_ITEMS or size == 4:
            offset, length = struct.unpack_from("<HH", raw, pos) if size >= 4 else (0, 0)
            heads.append((kind, None, (offset, length)))
            pos += size
        else:
            heads.append((kind, raw[pos:pos + size], None))
            pos += size
    backtrace = []
    if raw[pos:pos + 3] == b"\x01\x00\x12":           # a backtrace before the values
        uuid_count, offset_count = struct.unpack_from("<BH", raw, pos + 3)
        at = pos + 6
        uuids = [_uuid(raw[at + 16 * k:at + 16 * k + 16]) for k in range(uuid_count)]
        at += 16 * uuid_count
        offsets = struct.unpack_from(f"<{offset_count}I", raw, at)
        at += 4 * offset_count
        indexes = raw[at:at + offset_count]
        at += offset_count
        at += -at % 4
        backtrace = [(uuids[i] if i < len(uuids) else None, o) for i, o in zip(indexes, offsets)]
        pos = at
    values = raw[pos:]
    out = []
    for kind, inline, where in heads:
        if where is None:
            out.append(Item(kind, int.from_bytes(inline, "little", signed=True) if kind in NUMBER_ITEMS or
                            kind in PRECISION_ITEMS else bytes(inline), kind == 0x01, len(inline)))
            continue
        offset, length = where
        private = kind in PRIVATE_ITEMS
        if private:
            value = private_data[offset:offset + length] if private_data and length else None
        else:
            value = values[offset:offset + length]
        out.append(Item(kind, value, private))
    return out, backtrace


# -- the message --------------------------------------------------------------------------------------------

import re as _re

_SPEC = _re.compile(r"%(?:\{([^}]*)\})?([-+ #0']*)(\*|\d+)?(?:\.(\*|\d+))?(hh|h|ll|l|q|j|z|t|L)?([diouxXeEfgGaAcsSp@PmCD%])")


def _unsigned(value: int, size: int) -> int:
    return value & ((1 << (8 * size)) - 1) if size else value


def _text_of(value) -> str | None:
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).split(b"\0")[0].decode("utf-8", "replace")
    return str(value)


MAX_WIDTH = 4096                # a width or precision past this (crafted data) is not applied


def _bounded(value):
    return value if isinstance(value, int) and 0 <= value <= MAX_WIDTH else None


def _render(spec, item: Item | None, width, precision) -> str:
    try:
        return _render_value(spec, item, _bounded(width), _bounded(precision))
    except (struct.error, OverflowError, ValueError, TypeError):
        return f"<decode: {getattr(item, 'value', None)!r}>"[:200]


def _render_value(spec, item: Item | None, width, precision) -> str:
    annotation, flags, conv = (spec.group(1) or "").strip(), spec.group(2) or "", spec.group(6)
    words = {w.strip() for w in annotation.split(",")} if annotation else set()
    if item is None:
        return "<decode: missing data>"
    # a private value is printed where the log kept it (its private data); "<private>" where it did not
    if item.value is None or (item.kind == 0x01 and not item.size):
        return "<private>"
    value, size = item.value, len(item.value) if isinstance(item.value, (bytes, bytearray)) else 0
    decoded = decode_value(words, value, conv, item.size) if words - {"public", "private", "sensitive"} else None
    if decoded is not None:
        return decoded
    if "location:escape_only" in words and conv in "sS@":
        text = _text_of(value)
        return _json_string(text if text is not None else "")
    if conv in "sS@":
        text = _text_of(value)
        if text is None or (isinstance(value, (bytes, bytearray)) and not value):
            return "(null)"
        if precision is not None and isinstance(precision, int):
            text = text[:precision]
        if isinstance(width, int) and len(text) < width:
            text = text.ljust(width) if "-" in flags else text.rjust(width)
        return text
    if conv == "P":
        raw = bytes(value or b"")
        if "uuid_t" in words and len(raw) == 16:
            return _uuid(raw)
        return raw.hex()
    if isinstance(value, (bytes, bytearray)):
        value = int.from_bytes(value, "little", signed=True) if value else 0
    if not isinstance(value, int):
        return str(value)
    if "BOOL" in words:
        return "YES" if value else "NO"
    if "bool" in words:
        return "true" if value else "false"
    if "errno" in words or "darwin.errno" in words:
        import os
        try:
            return f"[{value}: {os.strerror(value)}]"
        except ValueError:
            return f"[{value}]"
    item_size = getattr(item, "size", 0) or 8
    if conv in "di":
        text = str(value)
    elif conv == "u":
        text = str(_unsigned(value, item_size))
    elif conv in "xX":
        text = format(_unsigned(value, item_size), conv)
        if "#" in flags and value:
            text = ("0x" if conv == "x" else "0X") + text
    elif conv == "o":
        text = format(_unsigned(value, item_size), "o")
    elif conv == "p":
        text = f"0x{_unsigned(value, 8):x}"
    elif conv == "c":
        text = chr(value & 0xFF)
    elif conv in "eEfgGaA":
        number = struct.unpack("<d", struct.pack("<q", value))[0] if item_size == 8 else \
            struct.unpack("<f", struct.pack("<i", value & 0xFFFFFFFF if value >= 0 else value))[0]
        text = ("%" + ("." + str(precision) if isinstance(precision, int) else "") + conv) % number
    else:
        text = str(value)
    if isinstance(width, int) and len(text) < width:
        text = text.rjust(width, "0" if "0" in flags and "-" not in flags else " ") if "-" not in flags \
            else text.ljust(width)
    return text


def format_message(fmt: str | None, values: list) -> str | None:
    """A message as `log show` prints it: the format string with each %-specifier given its value."""
    if fmt is None:
        return None
    queue = list(values)
    out, last = [], 0
    for spec in _SPEC.finditer(fmt):
        out.append(fmt[last:spec.start()])
        last = spec.end()
        if spec.group(6) == "%":
            out.append("%")
            continue
        width, precision = spec.group(3), spec.group(4)
        if width == "*":
            width = queue.pop(0).value if queue and queue[0].kind in PRECISION_ITEMS | NUMBER_ITEMS else None
        elif width:
            width = int(width)
        if precision == "*":
            precision = queue.pop(0).value if queue and queue[0].kind in PRECISION_ITEMS | NUMBER_ITEMS else None
        elif precision:
            precision = int(precision)
        while queue and queue[0].kind in PRECISION_ITEMS:       # a precision item not asked for by this one
            if spec.group(6) in "sS@P":
                precision = queue.pop(0).value
                break
            queue.pop(0)
        item = queue.pop(0) if queue else None
        out.append(_render(spec, item, width, precision))
    out.append(fmt[last:])
    return "".join(out).rstrip()       # log show drops a message's trailing white space (the kernel's end in "\n")


# -- Apple's value decoders (%{NAME}...), as log show renders them on macOS 27 -----------------------------
# Each was checked against log show on a VM's archive; a value no example showed falls back to its number.

import base64 as _base64

_TCP_FLAGS = [(0x01, "F"), (0x02, "S"), (0x04, "R"), (0x08, "P"), (0x10, "."), (0x20, "U"), (0x40, "E"), (0x80, "C")]
_TCP_STATES = ["CLOSED", "LISTEN", "SYN_SENT", "SYN_RECEIVED", "ESTABLISHED", "CLOSE_WAIT", "FIN_WAIT_1", "CLOSING",
               "LAST_ACK", "FIN_WAIT_2", "TIME_WAIT"]
_RR_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 13: "HINFO", 15: "MX", 16: "TXT", 17: "RP", 24: "SIG",
             25: "KEY", 28: "AAAA", 29: "LOC", 33: "SRV", 35: "NAPTR", 39: "DNAME", 41: "OPT", 43: "DS", 46: "RRSIG",
             47: "NSEC", 48: "DNSKEY", 50: "NSEC3", 51: "NSEC3PARAM", 64: "SVCB", 65: "HTTPS", 255: "ANY"}
_DNS_OPCODES = {0: "Query", 1: "IQuery", 2: "Status", 4: "Notify", 5: "Update"}
_DNS_RCODES = {0: "NoError", 1: "FormErr", 2: "ServFail", 3: "NXDomain", 4: "NotImp", 5: "Refused"}
_GAI_OPTIONS = {0x4: "in-app-browser", 0x8: "use-failover"}


def _hash_label(prefix: str, value: int) -> str:
    return f"<{prefix}:{_base64.b64encode((value & 0xFFFFFFFF).to_bytes(4, 'big')).decode().rstrip('=')}>"


def _dns_idflags(value: int) -> str:
    ident, flags = (value >> 16) & 0xFFFF, value & 0xFFFF
    parts = ["R" if flags & 0x8000 else "Q"]
    parts[0] += "/" + _DNS_OPCODES.get((flags >> 11) & 0xF, str((flags >> 11) & 0xF))
    for bit, name in ((0x0400, "AA"), (0x0200, "TC"), (0x0100, "RD"), (0x0080, "RA"), (0x0020, "AD"), (0x0010, "CD")):
        if flags & bit:
            parts.append(name)
    parts.append(_DNS_RCODES.get(flags & 0xF, str(flags & 0xF)))
    return f"id: 0x{ident:04X} ({ident}), flags: 0x{flags:04X} ({', '.join(parts)})"


def _domain_name(raw: bytes) -> str | None:
    """A DNS name in wire form (length-prefixed labels) as text ending in "."."""
    labels, pos = [], 0
    while pos < len(raw):
        n = raw[pos]
        if n == 0:
            return ".".join(labels) + "."
        if n > 63 or pos + 1 + n > len(raw):
            return None
        labels.append(raw[pos + 1:pos + 1 + n].decode("utf-8", "replace"))
        pos += 1 + n
    return None


def _json_string(text: str) -> str:
    import json

    return json.dumps(text, ensure_ascii=False).replace("/", "\\/")      # as Foundation's JSON writes it


def decode_value(words: set, value, conv: str, size: int) -> str | None:
    """The text of a value with one of Apple's decoders, or None where none of these applies."""
    number = value if isinstance(value, int) else None
    unsigned = _unsigned(number, size or 8) if number is not None else None
    if "mask.hash" in words and isinstance(value, (bytes, bytearray)):
        return f"<mask.hash: '{_base64.b64encode(bytes(value)).decode()}'>" if value else "<mask.hash: (null)>"
    for word, prefix in (("mdns:dn_hash", "dn"), ("mdns:s_hash", "s"), ("mdns:dl_hash", "dl")):
        if word in words and unsigned is not None:
            return _hash_label(prefix, unsigned)
    if unsigned is not None:
        if "mdns:yesno" in words:
            return "yes" if unsigned else "no"
        if "mdns:addrmv" in words:
            return {1: "add", 0: "rmv"}.get(unsigned)
        if "mdns:addrmv_upper" in words:
            return {1: "ADD", 0: "RMV"}.get(unsigned)
        if "mdns:acceptable" in words and unsigned == 1:
            return "acceptable"
        if "mdns:protocol" in words:
            return {1: "UDP", 2: "TCP"}.get(unsigned)
        if "mdns:rrtype" in words:
            return _RR_TYPES.get(unsigned)
        if "mdns:nreason" in words and unsigned == 1:
            return "no-data"
        if "mdns:time_duration" in words and unsigned < 60:
            return f"{unsigned}s"
        if "mdns:dns.idflags" in words:
            return _dns_idflags(unsigned)
        if "mdns:dns.counts" in words:
            return "/".join(str((unsigned >> shift) & 0xFFFF) for shift in (48, 32, 16, 0))
        if "mdns:gaiopts" in words:
            names = [name for bit, name in sorted(_GAI_OPTIONS.items()) if unsigned & bit]
            rest = unsigned & ~sum(_GAI_OPTIONS)
            if rest:
                return None
            return f"0x{unsigned:X} {{{', '.join(names)}}}" if names else f"0x{unsigned:X}"
        if "mdnsresponder:dns_scope_type" in words and unsigned in (0, 1):
            return ("Unscoped", "Interface scoped")[unsigned]
        if "network:tcp_flags" in words:
            return "[" + "".join(letter for bit, letter in _TCP_FLAGS if unsigned & bit) + "]"
        if "network:tcp_state" in words and unsigned < len(_TCP_STATES):
            return _TCP_STATES[unsigned]
        if "location:CLClientInUseLevel" in words and unsigned == 0:
            return '"kCLClientInUseLevelNotInUse"'
        if "bytes" in words and unsigned >= 1000:
            for unit, scale in (("GB", 10 ** 9), ("MB", 10 ** 6), ("kB", 10 ** 3)):
                if unsigned >= scale:
                    return f"{unsigned // scale} {unit}"
    if "mdnsresponder:domain_name" in words and isinstance(value, (bytes, bytearray)):
        return _domain_name(bytes(value))
    return None
