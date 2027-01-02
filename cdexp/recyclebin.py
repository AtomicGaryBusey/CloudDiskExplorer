"""The Recycle Bin's own records of what was deleted: where each item was, when it was deleted, and how big it was.

Windows 95 to XP keep one INFO2 file per user folder (RECYCLER\\<SID>\\INFO2 on NTFS, RECYCLED\\INFO2 on FAT): a 20-byte
header (version, ..., the record size at offset 12) and then fixed records: the path in the ANSI code page (260
bytes), the record number, the drive (0 = A:), the deletion time (FILETIME, UTC), the size on disk, and from Windows
2000 on the path again in UTF-16 (520 bytes: records of 800 bytes; Windows 95 and 98's are 280). The item itself is
kept beside it as D<drive letter><record number><extension> (Dc1.exe). When an item is restored or the bin emptied,
Windows zeroes the first byte of its ANSI path and leaves the rest, so such records are listed too, marked.

Windows Vista on keeps one $I file per item ($Recycle.Bin\\<SID>\\$IXXXXXX.ext; on removable drives in $RECYCLE.BIN
itself), and the item as $RXXXXXX.ext beside it: version (8 bytes), size (8), deletion time (FILETIME, 8), then the
path in UTF-16: 520 bytes in version 1 (Vista to 8.1), or a length in characters (4 bytes) and that many characters
in version 2 (Windows 10 on).

Read from the evidence as files; nothing here writes.
"""

from __future__ import annotations

import ntpath
import re
import struct
from dataclasses import dataclass

from . import ansi

INFO2_HEADER = 20
INFO2_RECORD_SIZES = (800, 280)
MAX_INFO2 = 64 << 20        # an INFO2 larger than this is not read (80,000 records)
MAX_I_FILE = 64 << 10       # a $I file is 544 bytes, or 28 + 2 x 32,767 characters at most
FILETIME_EPOCH = 116444736000000000   # 1601-01-01 to 1970-01-01, in 100 ns


@dataclass
class Item:
    format: str                  # "INFO2" or "$I v1" / "$I v2"
    original_path: str
    deleted_ns: int | None       # UTC, ns since 1970
    size: int | None
    record: int | None = None    # INFO2: the record number (the N of DcN)
    drive: str | None = None     # INFO2: the drive letter the record names
    purged: bool = False         # INFO2: restored or emptied (the ANSI path's first byte zeroed)
    note: str | None = None


def _ns(filetime: int) -> int | None:
    if not filetime:
        return None
    return (filetime - FILETIME_EPOCH) * 100


def _utf16(raw: bytes) -> str:
    return raw.decode("utf-16-le", "replace").split("\0", 1)[0]


def parse_info2(data: bytes) -> list[Item]:
    """The records of an INFO2 file. Raises ValueError when it is not one."""
    if len(data) < INFO2_HEADER:
        raise ValueError("too short for an INFO2 header")
    version, _, _, size, _ = struct.unpack_from("<5I", data, 0)
    if size not in INFO2_RECORD_SIZES:
        raise ValueError(f"record size {size} is not an INFO2's (800 or 280)")
    items = []
    for at in range(INFO2_HEADER, len(data) - size + 1, size):
        record = data[at:at + size]
        path_bytes = record[:260]
        number, drive = struct.unpack_from("<II", record, 260)
        filetime, physical = struct.unpack_from("<QI", record, 268)
        purged = path_bytes[0] == 0
        wide = _utf16(record[280:800]) if size == 800 else ""
        # A purged record's ANSI path lost its first character; the UTF-16 path (Windows 2000 on) keeps it
        narrow = ansi.text(path_bytes[1 if purged else 0:].split(b"\0", 1)[0])
        if wide:
            path, note = wide, None
        else:
            path = ("?" + narrow) if purged else narrow
            note = "the path's first character was zeroed when it was purged; the path is in the ANSI code page" \
                if purged else "the path is in the ANSI code page"
        items.append(Item(f"INFO2 v{version}", path, _ns(filetime), physical, number,
                          chr(ord("A") + drive) if drive < 26 else None, purged, note))
    return items


def parse_i(data: bytes) -> Item:
    """One $I file. Raises ValueError when it is not one."""
    if len(data) < 24:
        raise ValueError("too short for a $I file")
    version, size, filetime = struct.unpack_from("<QQQ", data, 0)
    if version == 1:
        if len(data) < 24 + 520:
            raise ValueError("a version 1 $I file is 544 bytes")
        path = _utf16(data[24:544])
    elif version == 2:
        if len(data) < 28:
            raise ValueError("too short for a version 2 $I file")
        count, = struct.unpack_from("<I", data, 24)
        if 28 + 2 * count > len(data):
            raise ValueError(f"its path of {count} characters runs past the end of the file")
        path = _utf16(data[28:28 + 2 * count])
    else:
        raise ValueError(f"version {version} is not a $I file's (1 or 2)")
    return Item(f"$I v{version}", path, _ns(filetime), size)


MAX_RECORD_BYTES = 256 << 20     # of all record files, in one reading of them


def within(pieces, limit: int) -> bytes:
    """The bytes of `pieces`, read no further than `limit`, whatever size the disk states."""
    data = bytearray()
    for piece in pieces:
        data += piece
        if len(data) > limit:
            raise ValueError(f"more than {limit} bytes: larger than any such file")
    return bytes(data)


class PastBudget(Exception):
    """The record files read so far reached the limit on all of them."""


class Reader:
    """Reads record files within bounds counted as the bytes come, not by the sizes the disk states: each file by its
    kind, and all of them together. `stream`: an index row -> its bytes in pieces."""

    def __init__(self, stream, total: int = MAX_RECORD_BYTES):
        self.stream, self.total, self.used = stream, total, 0

    def read(self, row) -> bytes:
        limit = MAX_I_FILE if row["name"].upper().startswith("$I") else MAX_INFO2
        if (row["size"] or 0) > limit:
            raise ValueError(f"{row['size']} bytes: larger than any such file ({limit})")
        if self.used >= self.total:
            raise PastBudget
        data = bytearray()
        for piece in self.stream(row):
            data += piece
            self.used += len(piece)
            if len(data) > limit:
                raise ValueError(f"more than {limit} bytes, though the disk gives {row['size']}: larger than any such file")
            if self.used > self.total:
                raise PastBudget
        return bytes(data)


INFO2_NAME = re.compile(r"(?i)^/(?:.*/)?(?:RECYCLER|RECYCLED)/(?:[^/]+/)?INFO2$")
I_NAME = re.compile(r"(?i)^/(?:.*/)?\$RECYCLE\.BIN/(?:[^/]+/)?\$I[^/]*$")


def record_name(name: str) -> bool:
    """Whether a file's name is a Recycle Bin record's (INFO2, or $I...): the files taken from a named folder."""
    return name.upper() == "INFO2" or name.upper().startswith("$I")


def parse_record(name: str, data: bytes) -> tuple[list[Item], bool]:
    """(items, is it INFO2) of a record file: INFO2 by its name, a $I file by its name; any other name (a record
    renamed when it was copied or carved) as a $I file, then as INFO2. Raises ValueError when it is neither."""
    if name.upper() == "INFO2":
        return parse_info2(data[:MAX_INFO2]), True
    if name.upper().startswith("$I"):
        return [parse_i(data[:MAX_I_FILE])], False
    try:
        return [parse_i(data[:MAX_I_FILE])], False
    except ValueError as as_i:
        try:
            return parse_info2(data[:MAX_INFO2]), True
        except ValueError as as_info2:
            raise ValueError(f"neither a $I file ({as_i}) nor INFO2 ({as_info2})") from None


def contents_name(item: Item, record_file: str) -> str | None:
    """The path of the deleted item itself: $R... beside a $I file, D<drive><n><ext> beside an INFO2."""
    folder, name = record_file.rsplit("/", 1)
    if item.format.startswith("$I"):
        # A record renamed when it was copied or carved names no $R file
        return f"{folder}/$R{name[2:]}" if name.upper().startswith("$I") else None
    if item.record is None or item.drive is None:
        return None
    return f"{folder}/D{item.drive.lower()}{item.record}{ntpath.splitext(item.original_path)[1]}"
