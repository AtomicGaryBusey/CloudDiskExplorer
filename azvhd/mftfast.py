"""Minimal, fast NTFS MFT record parser for building the file index.

dissect.ntfs parses every attribute of every record with a generic struct engine, which costs
about 400 µs per record (60 s for a typical Windows OS volume). Indexing only needs three
attributes, so this parser extracts just those with `struct`:

- $STANDARD_INFORMATION (0x10): the four timestamps
- $FILE_NAME (0x30): name, parent reference, and the $FILE_NAME timestamps
- unnamed $DATA (0x80): the file size

Attributes stored in extension records (files with an $ATTRIBUTE_LIST) are attributed to their
base record. File contents are still read through dissect.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

STANDARD_INFORMATION = 0x10
FILE_NAME = 0x30
DATA = 0x80
END = 0xFFFFFFFF

FILE_NAME_DOS = 2
FILETIME_EPOCH = 116444736000000000  # 1601-01-01 to 1970-01-01, in 100 ns units

_HEADER = struct.Struct("<4sHHQHHHHIIQH")  # through next_attr_id
_ATTR = struct.Struct("<IIBBHHH")
_RESIDENT = struct.Struct("<IH")
_NONRES_SIZES = struct.Struct("<QQQ")     # allocated, data (real), initialized
_SI_TIMES = struct.Struct("<QQQQ")
_FN = struct.Struct("<QQQQQQQIIBB")


def filetime_ns(value: int) -> int | None:
    if value == 0:
        return None
    return (value - FILETIME_EPOCH) * 100


def split_ref(ref: int) -> tuple[int, int]:
    """(segment number, sequence number) of a 64-bit file reference."""
    return ref & 0xFFFFFFFFFFFF, ref >> 48


@dataclass
class FileName:
    parent: int
    parent_seq: int
    name: str
    namespace: int
    btime: int | None
    mtime: int | None


@dataclass
class Record:
    segment: int
    sequence: int = 0
    in_use: bool = False
    is_dir: bool = False
    base: int = 0
    si: tuple | None = None          # (btime, mtime, ctime, atime) in ns
    size: int | None = None
    names: list[FileName] = field(default_factory=list)
    streams: dict[str, int] = field(default_factory=dict)   # named $DATA streams (ADS) -> size


def apply_fixups(buf: bytearray, sector: int = 512) -> bool:
    """Apply the update sequence array in place. Returns False if the record is torn."""
    usa_offset, usa_count = struct.unpack_from("<HH", buf, 4)
    if usa_count == 0 or usa_offset + usa_count * 2 > len(buf):
        return False
    usn = buf[usa_offset : usa_offset + 2]
    for i in range(1, usa_count):
        end = i * sector
        if end > len(buf):
            break
        if buf[end - 2 : end] != usn:
            return False
        buf[end - 2 : end] = buf[usa_offset + 2 * i : usa_offset + 2 * i + 2]
    return True


def parse_record(segment: int, raw: bytes) -> Record | None:
    """Parse one MFT record. Returns None for empty, corrupt or torn records."""
    if raw[:4] != b"FILE" or len(raw) < 64:
        return None
    buf = bytearray(raw)
    if not apply_fixups(buf):
        return None
    (_, _, _, _, sequence, _links, first_attr, flags, used, _alloc, base_ref, _) = _HEADER.unpack_from(buf, 0)
    record = Record(segment, sequence, bool(flags & 1), bool(flags & 2), split_ref(base_ref)[0])

    offset = first_attr
    limit = min(used, len(buf))
    while offset + 16 <= limit:
        attr_type, length, non_resident, name_length, name_offset, _flags, _id = _ATTR.unpack_from(buf, offset)
        if attr_type == END or length < 16 or offset + length > limit:
            break
        if attr_type == DATA and name_length:
            start = offset + name_offset
            stream = bytes(buf[start : start + name_length * 2]).decode("utf-16-le", "surrogatepass")
            if not non_resident:
                record.streams[stream] = _RESIDENT.unpack_from(buf, offset + 16)[0]
            elif struct.unpack_from("<Q", buf, offset + 16)[0] == 0:
                record.streams[stream] = _NONRES_SIZES.unpack_from(buf, offset + 40)[1]
            offset += length
            continue
        if not non_resident:
            value_length, value_offset = _RESIDENT.unpack_from(buf, offset + 16)
            value = offset + value_offset
            if value + value_length > offset + length:
                offset += length
                continue
            if attr_type == STANDARD_INFORMATION and value_length >= 32:
                record.si = tuple(filetime_ns(t) for t in _SI_TIMES.unpack_from(buf, value))
            elif attr_type == FILE_NAME and value_length >= 66:
                parent, fn_b, fn_m, _c, _a, _al, _real, _fl, _rp, nlen, namespace = _FN.unpack_from(buf, value)
                name = bytes(buf[value + 66 : value + 66 + nlen * 2]).decode("utf-16-le", "surrogatepass")
                parent_seg, parent_seq = split_ref(parent)
                record.names.append(FileName(parent_seg, parent_seq, name, namespace,
                                             filetime_ns(fn_b), filetime_ns(fn_m)))
            elif attr_type == DATA and name_length == 0:
                record.size = value_length
        elif attr_type == DATA and name_length == 0:
            lowest_vcn = struct.unpack_from("<Q", buf, offset + 16)[0]
            if lowest_vcn == 0:
                _allocated, real, _initialized = _NONRES_SIZES.unpack_from(buf, offset + 40)
                record.size = real
        offset += length
    return record


def parse_mft(stream, record_size: int, block: int = 16 << 20, corrupt: list | None = None) -> dict[int, Record]:
    """Parse a whole $MFT data stream, merging extension records into their base records.

    Segments whose records could not be parsed are appended to `corrupt` if given.
    """
    if corrupt is None:
        corrupt = []
    segment = 0
    pending: dict[int, Record] = {}
    extensions: list[Record] = []
    leftover = b""
    while True:
        # Streams may return short reads (e.g. at BitLocker region boundaries), so carry any
        # partial record over to the next read to keep segment numbers aligned.
        chunk = stream.read(block - block % record_size)
        if not chunk:
            break
        data = leftover + chunk
        usable = len(data) - len(data) % record_size
        leftover = data[usable:]
        for start in range(0, usable, record_size):
            try:
                record = parse_record(segment, data[start : start + record_size])
            except (struct.error, ValueError, IndexError):
                # A corrupt (or deliberately malformed) record must not abort the whole index.
                record = None
                corrupt.append(segment)
            if record is not None:
                if record.base:
                    extensions.append(record)
                else:
                    pending[segment] = record
            segment += 1
    for ext in extensions:
        base = pending.get(ext.base)
        if base is None or not ext.in_use:
            continue
        base.names.extend(ext.names)
        for stream, size in ext.streams.items():
            base.streams.setdefault(stream, size)
        if base.size is None and ext.size is not None:
            base.size = ext.size
    return pending
