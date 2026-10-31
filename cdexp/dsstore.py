"""macOS .DS_Store: what the Finder kept about a folder's items: their icon positions, view settings, comments, and
the names of items it saw there, often items since deleted or moved.

The file is a "buddy allocator" store (all big-endian): 4 bytes of 1, "Bud1", then the offset and size of the
allocator's root block and the offset again; offsets count from byte 4. The root block: the number of blocks, a
reserved word, the block addresses (each the offset with the low five bits holding log2 of the block's size; the
table is padded to a multiple of 256 entries), then a table of contents of named blocks ("DSDB": the record tree's
header) and 32 free lists. DSDB: the root node's block number, the tree's levels, its record count, node count and
page size. A node: 0 (a leaf) or the block number of its last child, the number of records, and the records (in an
internal node each after the block number of the child before it). A record: the item's name (a length in UTF-16
units and UTF-16BE), a four-character code ("Iloc" icon location, "cmmt" comment, "ph1S" physical size, "modD"
modified, ...), a four-character type and its value: "long" and "shor" (4 bytes), "bool" (1), "type" (4), "comp"
and "dutc" (8; dutc is 1/65536 seconds since 1904), "blob" (a length and bytes) and "ustr" (a length in UTF-16
units and UTF-16BE).

Records of items gone from the folder stay until the Finder rewrites them. Earlier copies of records are left in the
file's unused space, which carve() finds by their shape: of 225 .DS_Store files on a macOS 27 Mac, every tree held
the record count its header gave (4,451 in all), the free blocks were zeros but for 433 bytes, and 534 more records
were in the unused space past nodes' last records and in the root and DSDB blocks: 527 copies of live records and
7 earlier values, all of view settings (no earlier names).

"modD" and "moDD" are 8-byte blobs, little-endian Cocoa seconds (since 2001): the item's modification time when the
Finder recorded it; for 304 of 633 items still there, within a second of their modification time now. "ph1S" and
"lg1S" are its physical and logical sizes, "Iloc" its icon's x and y, and in a volume's .Trashes "ptbN" and "ptbL"
a trashed item's original name and folder (put back).
"""

from __future__ import annotations

import re
import struct
from datetime import datetime, timezone

MAX_FILE = 8 << 20          # a .DS_Store read (a macOS 27 Mac's largest of 225: 100 KiB)
MAX_BLOCKS = 1 << 16        # blocks in its allocator (real files: tens)
MAX_NAME = 1024
MAX_RECORDS = 1_000_000
MAX_DEPTH = 32
HFS_EPOCH = int(datetime(1904, 1, 1, tzinfo=timezone.utc).timestamp())
TYPES = {b"long": 4, b"shor": 4, b"bool": 1, b"type": 4, b"comp": 8, b"dutc": 8}
CODES = {"Iloc": "icon location", "cmmt": "comment", "ph1S": "physical size", "lg1S": "logical size",
         "modD": "modified", "moDD": "modified", "dilc": "desktop icon location", "extn": "extension",
         "fwi0": "window", "fwsw": "sidebar width", "fwvh": "window height", "icvo": "icon view options",
         "icvp": "icon view", "lsvp": "list view", "lsvP": "list view", "vstl": "view style", "vSrn": "version",
         "bwsp": "window", "pict": "background picture", "BKGD": "background", "ICVO": "icon view",
         "LSVO": "list view", "dscl": "disclosed", "GRP0": "group", "lssp": "list scroll", "icgo": "icon grid",
         "icsp": "icon scroll", "info": "info", "logS": "logical size", "lsvo": "list view options",
         "lsvt": "list text size", "glvp": "gallery view", "ptbN": "put back name", "ptbL": "put back location"}
_CARVE = re.compile(rb"(?=\x00\x00\x00([\x01-\xff])((?:[\x00-\xff][\x00-\xff]){1,255}?)"
                    rb"([A-Za-z0-9]{4})(long|shor|bool|blob|type|ustr|comp|dutc))", re.S)


class Store:
    """A parsed .DS_Store: blocks (number -> (offset, size) in the file), toc, and the tree's header."""

    def __init__(self, data: bytes):
        if len(data) < 36 or data[:8] != b"\x00\x00\x00\x01Bud1":
            raise ValueError("not a .DS_Store (no Bud1 header)")
        self.data = data
        root, size, again = struct.unpack_from(">III", data, 8)
        if root != again:
            raise ValueError(f"the header's two root offsets differ ({root}, {again})")
        r = self._at(root, size)
        count = struct.unpack_from(">I", r, 0)[0]
        if count > min(MAX_BLOCKS, len(r) // 4):
            raise ValueError(f"{count} blocks claimed (the root block holds {len(r) // 4} at most)")
        self.blocks = {}
        for n in range(count):
            if 8 + 4 * n + 4 > len(r):
                raise ValueError("the block table runs past the root block")
            addr = struct.unpack_from(">I", r, 8 + 4 * n)[0]
            if addr:
                self.blocks[n] = (addr & ~0x1F, 1 << (addr & 0x1F))
        pos = 8 + 4 * (-(-count // 256) * 256)
        self.toc = {}
        (entries,) = struct.unpack_from(">I", r, pos)
        pos += 4
        for _ in range(min(entries, 256)):
            n = r[pos]
            name = r[pos + 1:pos + 1 + n].decode("latin-1")
            self.toc[name] = struct.unpack_from(">I", r, pos + 1 + n)[0]
            pos += 5 + n
        if "DSDB" not in self.toc:
            raise ValueError("no DSDB (record tree) in the table of contents")
        db = self.block(self.toc["DSDB"])
        self.root_node, self.levels, self.record_count, self.node_count, self.page_size = struct.unpack_from(">5I", db)

    def _at(self, offset: int, size: int) -> bytes:
        if offset + 4 + size > len(self.data):
            raise ValueError(f"a block at {offset} of {size} bytes runs past the file")
        return self.data[offset + 4:offset + 4 + size]

    def block(self, number: int) -> bytes:
        if number not in self.blocks:
            raise ValueError(f"block {number} is not allocated")
        return self._at(*self.blocks[number])

    def records(self, notes: list) -> list[dict]:
        """The tree's records, in its order (by name, then code), each with its offset in the file."""
        out, seen = [], set()

        def walk(number: int, depth: int):
            if number in seen or depth > MAX_DEPTH:
                notes.append(f"block {number} reached twice or too deep: not read again")
                return
            seen.add(number)
            node = self.block(number)
            base = self.blocks[number][0] + 4
            last, count = struct.unpack_from(">II", node)
            pos = 8
            for _ in range(count):
                if len(out) >= MAX_RECORDS:
                    return
                if last:
                    child = struct.unpack_from(">I", node, pos)[0]
                    pos += 4
                    walk(child, depth + 1)
                rec, after = record(node, pos)
                out.append({**rec, "offset": base + pos})
                pos = after
            if last:
                walk(last, depth + 1)

        walk(self.root_node, 0)
        if len(out) != self.record_count:
            notes.append(f"{len(out)} records read; the tree's header says {self.record_count}")
        return out

    def earlier(self, live: list[dict], limit: int = 100_000) -> list[dict]:
        """Records found by their shape anywhere else in the file: in free blocks, past the last record of a node and
        in the root and DSDB blocks' unused space (where the Finder leaves earlier copies), except those the same as
        a live record. Each with its offset."""
        at = {r["offset"] for r in live}
        same = {(r["name"], r["code"], repr(r["value"])) for r in live}
        return [{**r, "offset": off} for off, r in carve(self.data, [(36, len(self.data))], limit)
                if off not in at and (r["name"], r["code"], repr(r["value"])) not in same]


def record(buf: bytes, pos: int) -> tuple[dict, int]:
    """The record at pos: ({name, code, type, value}, the position after it)."""
    (n,) = struct.unpack_from(">I", buf, pos)
    if n > MAX_NAME or pos + 4 + 2 * n + 8 > len(buf):
        raise ValueError(f"a record at {pos} with a {n}-character name past the node")
    name = buf[pos + 4:pos + 4 + 2 * n].decode("utf-16-be", "surrogatepass")
    pos += 4 + 2 * n
    code, kind = buf[pos:pos + 4].decode("latin-1"), buf[pos + 4:pos + 8]
    pos += 8
    if kind in TYPES:
        raw = buf[pos:pos + TYPES[kind]]
        if len(raw) < TYPES[kind]:
            raise ValueError(f"a {kind.decode()} value at {pos} past the node")
        pos += TYPES[kind]
        value = {b"long": lambda: struct.unpack(">i", raw)[0], b"shor": lambda: struct.unpack(">i", raw)[0],
                 b"bool": lambda: bool(raw[0]), b"type": lambda: raw.decode("latin-1"),
                 b"comp": lambda: struct.unpack(">Q", raw)[0], b"dutc": lambda: struct.unpack(">Q", raw)[0]}[kind]()
    elif kind == b"blob":
        (n,) = struct.unpack_from(">I", buf, pos)
        value = buf[pos + 4:pos + 4 + n]
        if len(value) < n:
            raise ValueError(f"a blob at {pos} past the node")
        pos += 4 + n
    elif kind == b"ustr":
        (n,) = struct.unpack_from(">I", buf, pos)
        raw = buf[pos + 4:pos + 4 + 2 * n]
        if len(raw) < 2 * n:
            raise ValueError(f"a ustr at {pos} past the node")
        value = raw.decode("utf-16-be", "surrogatepass")
        pos += 4 + 2 * n
    else:
        raise ValueError(f"unknown value type {kind!r} at {pos}")
    return {"name": name, "code": code, "type": kind.decode("latin-1"), "value": value}, pos


def dutc_ns(value: int) -> int | None:
    """A dutc value (1/65536 seconds since 1904) in ns since 1970."""
    try:
        return (value * 1_000_000_000 >> 16) + HFS_EPOCH * 1_000_000_000
    except (OverflowError, TypeError):
        return None


def time_ns(rec: dict) -> int | None:
    """A record's time in ns since 1970: modD and moDD (little-endian Cocoa seconds), or a dutc value."""
    if rec["code"] in ("modD", "moDD") and rec["type"] == "blob" and len(rec["value"]) == 8:
        seconds = struct.unpack("<d", rec["value"])[0]
        if seconds != seconds or abs(seconds) > 1e11:          # NaN or far outside any date
            return None
        return round((seconds + 978_307_200) * 1_000_000) * 1000
    if rec["type"] == "dutc":
        return dutc_ns(rec["value"])
    return None


def describe(rec: dict) -> str | None:
    """A record's value as text: numbers, positions, comments; a blob by its length (times: time_ns)."""
    code, kind, value = rec["code"], rec["type"], rec["value"]
    if code == "Iloc" and kind == "blob" and len(value) >= 8:
        x, y = struct.unpack_from(">II", value)
        return f"x={x}, y={y}"
    if kind == "blob":
        if value[:8] == b"bplist00":
            return f"property list, {len(value)} bytes"
        return f"{len(value)} bytes"
    return None if value is None else str(value)


def carve(data: bytes, ranges: list[tuple[int, int]], limit: int = 100_000) -> list[tuple[int, dict]]:
    """Records whose shape is found in these byte ranges (free blocks: older versions of the tree): (offset,
    record), each read as a whole record with a printable name."""
    out = []
    for start, end in ranges:
        chunk = data[start:end]
        for m in _CARVE.finditer(chunk):
            n = m.group(1)[0]
            pos = m.start()
            try:
                rec, _ = record(chunk, pos)
            except Exception:
                continue
            if len(rec["name"]) != n or not rec["name"].isprintable() or not rec["name"]:
                continue
            out.append((start + pos, rec))
            if len(out) >= limit:
                return out
    return out
