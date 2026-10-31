"""Apple bookmark data ("book"): what an alias or a recent item stored about its target when it was made, read
without resolving it.

The layout (all little-endian but dates): "book", the total length (4 bytes), a version (4), the header's length
(4, then reserved to it); at the header's end, the offset of the first table of contents from there (4). Each
table: its length (4), 0xFFFFFFFE (4), an identifier (4), the next table's offset (4, 0 for none), the number of
entries (4), and entries of key (4), item offset (4) and a reserved word (4). An item, at its offset from the header's
end: its length (4), its type (4) and its bytes: a string (0x0101, UTF-8), data (0x0201), a number (0x0301-0x0306:
int8, int16, int32, int64, float32, float64), a date (0x0400, big-endian float64 seconds since 2001), false (0x0500),
true (0x0501), an array (0x0601, item offsets), a dictionary (0x0701, key and value offsets), a UUID (0x0801), a URL
(0x0901) or a relative URL (0x0902, base and relative item offsets).

The keys read here, checked against what Foundation's NSURL resourceValuesForKeys:fromBookmarkData: gave for the
same bookmarks on macOS 27: 0x1003 the target's URL where it is not a file (AirDrop, a Finder tag, a server; Foundation
gives "/" as its path), 0x1004 the target's path components, 0x1005 their file IDs (inodes), 0x1040 the target's
creation date, 0x2002 the volume's path, 0x2010 its name, 0x2011 its UUID, 0x2012 its size and 0x2013 its creation
date. Other keys are kept by number.
"""

from __future__ import annotations

import struct

COCOA_EPOCH = 978_307_200
MAX_DEPTH = 16
MAX_VISITS = 100_000        # item references followed in one bookmark (the VM's: under 100)
MAX_URL = 1 << 16           # a relative URL's joined length
KEYS = {0x1003: "url", 0x1004: "path", 0x1005: "file_ids", 0x1040: "created", 0x2002: "volume_path",
        0x2010: "volume_name", 0x2011: "volume_uuid", 0x2012: "volume_size", 0x2013: "volume_created"}


class Bookmark(dict):
    """Each key read: KEYS' names where known, else the number."""


def _date_ns(seconds: float) -> int | None:
    try:
        return round((seconds + COCOA_EPOCH) * 1_000_000) * 1000
    except (OverflowError, ValueError):
        return None


def parse(raw: bytes) -> Bookmark:
    if len(raw) < 16 or raw[:4] != b"book":
        raise ValueError("not bookmark data (no 'book' header)")
    total, _version, header = struct.unpack_from("<III", raw, 4)
    if header < 16 or header + 4 > len(raw):
        raise ValueError(f"bookmark header length {header} past the data")
    data = raw[header:min(len(raw), total) if total >= header else len(raw)]

    done, busy, visits = {}, set(), [0]

    def item(offset: int, depth: int = 0):
        """The item at offset, each read once: a reference back to one being read, past MAX_DEPTH or past
        MAX_VISITS references in all is None."""
        visits[0] += 1
        if offset in done:
            return done[offset]
        if depth > MAX_DEPTH or offset in busy or visits[0] > MAX_VISITS or offset + 8 > len(data):
            return None
        busy.add(offset)
        value = read(offset, depth)
        busy.discard(offset)
        done[offset] = value
        return value

    def read(offset: int, depth: int):
        length, kind = struct.unpack_from("<II", data, offset)
        body = data[offset + 8:offset + 8 + length]
        if len(body) < length:
            return None
        major = kind & 0xFF00
        if kind == 0x0101:
            return body.decode("utf-8", "surrogateescape")
        if kind == 0x0201:
            return body
        if major == 0x0300:
            fmt = {0x0301: "<b", 0x0302: "<h", 0x0303: "<i", 0x0304: "<q", 0x0305: "<f", 0x0306: "<d"}.get(kind)
            return struct.unpack_from(fmt, body)[0] if fmt and len(body) >= struct.calcsize(fmt) else None
        if kind == 0x0400:
            return ("date", struct.unpack(">d", body[:8])[0]) if length >= 8 else None
        if kind in (0x0500, 0x0501):
            return kind == 0x0501
        if kind == 0x0601:
            return [item(o, depth + 1) for o in struct.unpack(f"<{length // 4}I", body[:length // 4 * 4])]
        if kind == 0x0701:
            offs = struct.unpack(f"<{length // 4}I", body[:length // 4 * 4])
            return {_key(item(k, depth + 1)): item(v, depth + 1) for k, v in zip(offs[::2], offs[1::2])}
        if kind == 0x0801 and length == 16:
            h = body.hex().upper()
            return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"
        if kind == 0x0901:
            return body.decode("utf-8", "surrogateescape")
        if kind == 0x0902 and length >= 8:
            base, rel = struct.unpack_from("<II", body)
            parts = [item(base, depth + 1), item(rel, depth + 1)]
            joined = "".join(p for p in parts if isinstance(p, str))
            return joined if len(joined) <= MAX_URL else None
        return ("type", kind, body)

    found = Bookmark()
    if len(data) < 4:
        return found
    toc, seen = struct.unpack_from("<I", data, 0)[0], set()
    while toc and toc not in seen and toc + 20 <= len(data):
        seen.add(toc)
        _length, magic, _ident, following, count = struct.unpack_from("<IIIII", data, toc)
        if magic != 0xFFFFFFFE:
            break
        for n in range(min(count, (len(data) - toc - 20) // 12)):
            key, offset, _ = struct.unpack_from("<III", data, toc + 20 + 12 * n)
            if key & 0x80000000:            # a key that is itself a string item
                continue
            name = KEYS.get(key, key)
            if name not in found:
                value = item(offset)
                if isinstance(value, tuple) and value[0] == "date":
                    value = _date_ns(value[1])
                found[name] = value
        toc = following
    return found


def _key(value):
    """A dictionary item's key as given where it is text or a number; otherwise only its type's name (a repr would
    walk a shared structure once per reference)."""
    return value if isinstance(value, (str, int)) else f"<{type(value).__name__}>"


def path(b: Bookmark) -> str | None:
    """The target's path: its components joined from "/"."""
    parts = b.get("path")
    if not isinstance(parts, list) or not all(isinstance(p, str) for p in parts):
        return None
    return "/" + "/".join(parts)
