"""macOS Spotlight's store (store.db and .store.db in /.Spotlight-V100/Store-V2/UUID): the metadata Spotlight indexed
for each file: its name, parent, kind and content type, dates (created, modified, added, last used, downloaded), use
count, where it was downloaded from, and more. Records stay after their file is deleted.

store.db (version 2, "8tsd"; little-endian): a 4 KiB header (at 36 the header's, block 0's and the blocks' sizes; at
48 the first blocks of the property, category, 0x41 and two index tables, 0 when those are in the dbStr-N.map files
beside it, as on macOS 27; at 0x144 the store's path), then block 0 ("2mbd"; its count at 8, and from 20 an entry
per metadata block: the last item ID in it, its page number (of 4 KiB) and a size) and the blocks ("2pbd": physical
and logical size, type, an unknown word, the next block of a table). A metadata block (type 0x09, with 0x1000 for
LZ4, 0x2000 for LZFSE, otherwise zlib) holds from 20 its compressed data: LZ4 in "bv41" chunks (each may refer back
into the chunk before it), "bv4-" stored chunks, ending "bv4$"; LZFSE in "bvx" streams. Decompressed, it is a
series of items: a size (4), then the item ID (the file's inode), a flags byte, a store ID, the parent's ID and when
the item was last updated (Unix microseconds), each a variable-size number; then its properties, each a step from the
last property's number (a variable-size number; 0 ends them) and a value whose shape the property's value type
gives (numbers, floats, doubles, Cocoa dates, strings, data, and references into the category and index tables).

The dbStr-N.map files: 1 the properties (name, value type, property type), 2 the categories (names, kinds, content
types), 4 and 5 two tables of category lists; each a header, an offsets file (an offset per entry; 1 deleted) and
the entries' data.

Written from Yogesh Khatri's spotlight_parser (no code copied). Checked on the cdexp-macOS VM (macOS 27.0.1): its
Data volume's store held 3,709 items; for all 3,630 whose ID was an inode on the volume, the volume's name for that
inode was the item's _kMDItemFileName (3,621 also with the same parent); 78 IDs were inodes no longer on it. Its
LZ4 chunks that refer to the chunk before decompressed to their stated sizes, and every item read to its end. The
older layout, with the tables in store.db's own blocks, and LZFSE and zlib blocks were not seen; a compressed LZFSE
block is noted, not read; version 1 stores ("7tsd", before macOS 10.13) are not read.
"""

from __future__ import annotations

import re
import struct
import zlib

COCOA_EPOCH = 978_307_200
PAGE = 0x1000
MAX_STORE = 4 << 30
MAX_BLOCK = 1 << 26
MAX_ITEMS = 10_000_000       # items in a store, all blocks together
MAX_TOTAL = 1 << 30          # bytes decompressed from a store's blocks, all together
MAX_PATH = 4096              # a path's length, in characters
MAX_PATH_TOTAL = 1 << 28     # characters of all the paths built for a store
MAX_VALUES = 1 << 20
MAX_MAP = 1 << 30
_LANGUAGE = re.compile(rb"\x16\x02[^\x00]{0,2}")


def varnum(b: bytes, p: int) -> tuple[int, int]:
    """Spotlight's variable-size number at p: (value, the position after it). The first byte's high bits say how
    many bytes follow (big-endian), its low bits the value's top."""
    f = b[p]
    if f < 0x80:
        return f, p + 1
    if f & 0xF0 == 0xF0:
        if f & 0x0F == 0x0F:
            extra, top = 8, 0
        elif f & 0x0E == 0x0E:
            extra, top = 7, 0
        elif f & 0x0C == 0x0C:
            extra, top = 6, 0
        elif f & 0x08 == 0x08:
            extra, top = 5, 0
        else:
            extra, top = 4, f & 0x0F
    elif f & 0xE0 == 0xE0:
        extra, top = 3, f & 0x1F
    elif f & 0xC0 == 0xC0:
        extra, top = 2, f & 0x3F
    else:
        extra, top = 1, f & 0x7F
    if p + 1 + extra > len(b):
        raise ValueError("a number past the data")
    return (top << (8 * extra)) + int.from_bytes(b[p + 1:p + 1 + extra], "big"), p + 1 + extra


def _index_varnum(b: bytes, p: int) -> tuple[int, int]:
    value, shift = 0, 0
    while True:
        x = b[p]
        p += 1
        value |= (x & 0x7F) << shift
        shift += 7
        if not x & 0x80 or shift > 63:
            return value, p


def lz4_block(src: bytes, size: int, dictionary: bytes = b"") -> bytes:
    """An LZ4 block of size bytes, whose matches may reach back into dictionary (the chunk before)."""
    out = bytearray(dictionary)
    start, end, pos = len(out), len(dictionary) + size, 0
    while pos < len(src) and len(out) < end:
        token = src[pos]
        pos += 1
        n = token >> 4
        if n == 15:
            while pos < len(src):
                b = src[pos]
                pos += 1
                n += b
                if b != 255:
                    break
        out += src[pos:pos + n]
        pos += n
        if pos + 2 > len(src) or len(out) >= end:
            break
        offset = src[pos] | src[pos + 1] << 8
        pos += 2
        n = token & 15
        if n == 15:
            while pos < len(src):
                b = src[pos]
                pos += 1
                n += b
                if b != 255:
                    break
        n = min(n + 4, end - len(out))
        if offset == 0 or offset > len(out):
            raise ValueError(f"an LZ4 match {offset} bytes back, before the data")
        at = len(out) - offset
        if offset >= n:
            out += out[at:at + n]
        else:
            for i in range(n):
                out.append(out[at + i])
    if len(out) != end:
        raise ValueError(f"an LZ4 chunk gave {len(out) - start} bytes of {size}")
    return bytes(out[start:end])


def _entries(offsets: bytes) -> list[tuple[int, int]]:
    out = []
    for i in range(1, len(offsets) // 4):
        (o,) = struct.unpack_from("<I", offsets, 4 * i)
        if o == 0:
            break
        if o != 1:              # 1: a deleted entry
            out.append((i, o))
    return out


class Tables:
    """The property, category and two index tables: from the dbStr-N.map files (data and offsets) or store.db."""

    def __init__(self):
        self.properties: dict[int, tuple[str, int, int]] = {}     # number -> (name, property type, value type)
        self.categories: dict[int, bytes] = {}
        self.index1: dict[int, tuple] = {}
        self.index2: dict[int, tuple] = {}

    def from_maps(self, maps: dict[int, tuple[bytes, bytes]]):
        """maps: {N: (dbStr-N.map.data, dbStr-N.map.offsets)} for N in 1, 2, 4, 5."""
        data, offs = maps[1]
        for i, o in _entries(offs):
            size, p = varnum(data, o)
            if p + 2 <= len(data):
                self.properties[i] = (data[p + 2:p + size].split(b"\0")[0].decode("utf-8", "replace"), data[p + 1],
                                      data[p])
        data, offs = maps[2]
        for i, o in _entries(offs):
            size, p = varnum(data, o)
            self.categories[i] = data[p:p + size].split(b"\0")[0]
        for n, table, extra in ((4, self.index1, 0), (5, self.index2, 1)):
            if n not in maps:
                continue
            data, offs = maps[n]
            for i, o in _entries(offs):
                _, p = _index_varnum(data, o)
                size, p = varnum(data, p)
                p += extra
                count = min(size // 4, (len(data) - p) // 4)
                table[i] = struct.unpack_from(f"<{count}i", data, p) if count > 0 else ()
        return self


def _strip(value: bytes) -> str:
    return _LANGUAGE.sub(b"", value).decode("utf-8", "surrogateescape")


class Store:
    """A version 2 store.db."""

    def __init__(self, data: bytes):
        if data[:4] == b"7tsd":
            raise ValueError("a version 1 store (7tsd, before macOS 10.13): not read")
        if len(data) < PAGE or data[:4] != b"8tsd":
            raise ValueError("not a Spotlight store (no 8tsd header)")
        self.data = data
        self.flags = struct.unpack_from("<I", data, 4)[0]
        self.header_size, self.block0_size, self.block_size = struct.unpack_from("<III", data, 36)
        self.table_blocks = struct.unpack_from("<5I", data, 48)
        self.path = data[0x144:0x244].split(b"\0")[0].decode("utf-8", "replace")
        if not (PAGE <= self.header_size and 0 < self.block0_size <= MAX_BLOCK and 0 < self.block_size <= MAX_BLOCK):
            raise ValueError("block sizes out of range")
        b0 = data[self.header_size:self.header_size + self.block0_size]
        if b0[:4] not in (b"1mbd", b"2mbd"):
            raise ValueError(f"no block 0 (found {b0[:4]!r})")
        count = min(struct.unpack_from("<I", b0, 8)[0], (len(b0) - 20) // 16)
        self.pages = [struct.unpack_from("<QII", b0, 20 + 16 * i)[1] for i in range(count)]

    @property
    def tables_in_maps(self) -> bool:
        return self.table_blocks[0] == 0

    def _block(self, page: int) -> bytes:
        at = page * PAGE
        block = self.data[at:at + self.block_size]
        if len(block) < 32 or block[:4] != b"2pbd":
            raise ValueError(f"no block at page {page}")
        return block

    def tables(self) -> Tables:
        """The tables from store.db's own blocks (the older layout): property, category and index chains."""
        t = Tables()
        prop, cat, _unknown, idx1, idx2 = self.table_blocks
        for first, kind in ((prop, 0x11), (cat, 0x21), (idx1, 0x81), (idx2, 0x81)):
            page, seen = first, set()
            while page and page not in seen:
                seen.add(page)
                block = self._block(page)
                logical, block_type, _, following = struct.unpack_from("<IIII", block, 8)
                if block_type != kind:
                    raise ValueError(f"block {page} is type {block_type:#x}, not {kind:#x}")
                pos, end = 32, min(logical, len(block))
                while pos + 4 < end:
                    if kind == 0x11:
                        n, vt, pt = struct.unpack_from("<IBB", block, pos)
                        name = block[pos + 6:end].split(b"\0")[0]
                        t.properties[n] = (name.decode("utf-8", "replace"), pt, vt)
                        pos += 6 + len(name) + 1
                    elif kind == 0x21:
                        (n,) = struct.unpack_from("<I", block, pos)
                        name = block[pos + 4:end].split(b"\0")[0]
                        t.categories[n] = name
                        pos += 4 + len(name) + 1
                    else:
                        (n,) = struct.unpack_from("<I", block, pos)
                        size, pos = varnum(block, pos + 4)
                        pos += size % 4
                        count = size // 4
                        (t.index1 if first == idx1 else t.index2)[n] = struct.unpack_from(f"<{count}i", block, pos)
                        pos += 4 * count
                page = following
        return t

    def metadata(self, notes: list):
        """Each metadata block's decompressed items data: (page, data)."""
        total = 0
        for page in dict.fromkeys(self.pages):          # a page listed twice is read once
            if total > MAX_TOTAL:
                notes.append(f"more than {MAX_TOTAL} bytes decompressed: the rest of the blocks not read")
                return
            try:
                block = self._block(page)
                logical, block_type, plain = struct.unpack_from("<III", block, 8)
                if block_type & 0xFF != 0x09:
                    raise ValueError(f"type {block_type:#x}, not a metadata block")
                end = min(logical, len(block))
                if block_type & 0x1000:
                    out, pos, before = bytearray(), 20, b""
                    while pos + 8 <= end:
                        magic = block[pos:pos + 4]
                        if magic == b"bv41":
                            size, packed = struct.unpack_from("<II", block, pos + 4)
                            if size > MAX_BLOCK:
                                raise ValueError(f"an LZ4 chunk of {size} bytes")
                            if len(out) + size > MAX_BLOCK:
                                raise ValueError(f"decompresses past {MAX_BLOCK} bytes")
                            before = lz4_block(block[pos + 12:pos + 12 + packed], size, before)
                            out += before
                            pos += 12 + packed
                        elif magic == b"bv4-":
                            (size,) = struct.unpack_from("<I", block, pos + 4)
                            before = block[pos + 8:pos + 8 + size]
                            out += before
                            pos += 8 + size
                        else:
                            break
                elif block_type & 0x2000:
                    # LZFSE: only a stored ("bvx-") stream is read. No store seen used LZFSE, and the decoder at hand
                    # has no output limit, so a compressed stream is noted, not decompressed.
                    if block[20:24] != b"bvx-":
                        raise ValueError(f"an LZFSE stream ({block[20:24]!r}): not read")
                    out = block[28:28 + min(struct.unpack_from("<I", block, 24)[0], MAX_BLOCK)]
                else:
                    d = zlib.decompressobj()
                    out = d.decompress(block[20:end], MAX_BLOCK)
                if len(out) > MAX_BLOCK:
                    raise ValueError("decompressed past the block limit")
                total += len(out)
                yield page, bytes(out)
            except Exception as exc:
                notes.append(f"metadata block at page {page}: {str(exc)[:200]}")


def items(data: bytes, tables: Tables, notes: list, budget: list | None = None):
    """The items of a metadata block's data: {id, flags, store_id, parent, updated (Unix us), values, note}. budget,
    [items left], is shared by a store's blocks."""
    budget = budget if budget is not None else [MAX_ITEMS]
    pos, count = 0, 0
    while pos + 4 <= len(data):
        (size,) = struct.unpack_from("<I", data, pos)
        rec = data[pos + 4:pos + 4 + size]
        pos += 4 + size
        if not size or len(rec) < size:
            break
        count += 1
        budget[0] -= 1
        if budget[0] < 0:
            if budget[0] == -1:
                notes.append(f"more than {MAX_ITEMS} items in the store: the rest not read")
            return
        yield item(rec, tables)


def item(rec: bytes, tables: Tables) -> dict:
    p = 0
    out = {"id": None, "flags": None, "store_id": None, "parent": None, "updated": None, "values": {}, "note": None}
    try:
        out["id"], p = varnum(rec, p)
        out["flags"] = rec[p]
        out["store_id"], p = varnum(rec, p + 1)
        out["parent"], p = varnum(rec, p)
        out["updated"], p = varnum(rec, p)
        number = 0
        while p < len(rec):
            step, p = varnum(rec, p)
            if step in (0, 0xFFFFFFFF):
                break
            number += step
            prop = tables.properties.get(number)
            if prop is None:
                out["note"] = f"property {number} not in the table: the rest of the item not read"
                break
            name, ptype, vtype = prop
            many = bool(ptype & 2)
            if vtype in (0, 2) or (vtype in (6, 8) and not many) or (vtype == 7 and not many):
                value, p = varnum(rec, p)
            elif vtype == 6:
                a, p = varnum(rec, p)
                b, p = varnum(rec, p)
                value = [a, b]
            elif vtype == 8:
                value = []
                for _ in range(4):
                    v, p = varnum(rec, p)
                    value.append(v)
            elif vtype == 7:
                n, p = varnum(rec, p)
                value = []
                for _ in range(min(n >> 3, MAX_VALUES)):
                    v, p = varnum(rec, p)
                    value.append(v)
            elif vtype in (9, 0x0A, 0x0C):
                width, fmt = (4, "<f") if vtype == 9 else (8, "<d")
                if many:
                    n, p = varnum(rec, p)
                    count = min(n // width, (len(rec) - p) // width)
                    value = list(struct.unpack_from(f"<{count}{fmt[1]}", rec, p))
                    p += n
                else:
                    (value,) = struct.unpack_from(fmt, rec, p)
                    p += width
                if vtype == 0x0C:
                    value = [cocoa_ns(v) for v in value] if many else cocoa_ns(value)
            elif vtype == 0x0B:
                n, p = varnum(rec, p)
                strings = [_strip(s) for s in rec[p:p + n].split(b"\0") if s]
                p += n
                value = strings if many else (strings[0] if strings else "")
            elif vtype == 0x0E:
                n, p = varnum(rec, p)
                raw = rec[p:p + n]
                p += n
                if ptype & 0x80:
                    value = raw[:-1] if raw else b""
                elif many:
                    value = [_strip(s) for s in raw.split(b"\0") if s]
                else:
                    value = _strip(raw.rstrip(b"\0"))
            elif vtype == 0x0F:
                ref, p = varnum(rec, p)
                value = category(tables, ptype, ref)
            else:
                out["note"] = f"value type {vtype} of {name} not known: the rest of the item not read"
                break
            out["values"][name] = value
        if p > len(rec):
            out["note"] = "the item's last value runs past its end"
    except (IndexError, struct.error, ValueError) as exc:
        out["note"] = f"the item stops early ({exc})"
    return out


def category(tables: Tables, ptype: int, ref: int):
    """A reference into the categories: a kind (the first name of an index 2 list), a content type tree (the names
    of an index 1 list) or a content type (a category itself)."""
    if ref >= 1 << 31:
        return None
    if ptype & 3 == 3:
        for n in tables.index2.get(ref, ()):
            if n >= 0 and n in tables.categories:
                return _strip(tables.categories[n].split(b"\x16\x02")[0])
        return None
    if ptype & 2:
        return [_strip(tables.categories[n]) for n in tables.index1.get(ref, ()) if n >= 0 and n in tables.categories]
    found = tables.categories.get(ref)
    return _strip(found) if found is not None else None


def cocoa_ns(seconds) -> int | None:
    if not isinstance(seconds, float) or seconds != seconds or abs(seconds) > 1e11:
        return None
    return round((seconds + COCOA_EPOCH) * 1_000_000) * 1000


def paths(found: dict[int, tuple[int, str]]) -> dict[int, str]:
    """Each item's path from the items' parents and names ({id: (parent, name)}); the root is item 2."""
    out: dict[int, str] = {2: "/"}
    failed: set[int] = set()
    left = [MAX_PATH_TOTAL]

    def walk(n: int) -> str | None:
        chain, at = [], n
        while at not in out:
            if at in failed or at in chain or len(chain) > 4096 or at not in found:
                failed.update(chain)
                return None
            chain.append(at)
            at = found[at][0]
        base = out[at]
        for k in reversed(chain):
            base = (base.rstrip("/") + "/" + found[k][1]) if found[k][1] else base
            left[0] -= len(base)
            if len(base) > MAX_PATH or left[0] < 0:     # too long, or the store's budget spent: no path
                failed.update(chain)
                return None
            out[k] = base
        return out[n]

    for n in found:
        walk(n)
    return out
