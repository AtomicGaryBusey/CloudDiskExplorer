"""ZFS's packed name-value lists in their XDR encoding (a vdev label's configuration, and later the MOS's packed
config): a 4-byte header (encoding 1 for XDR, then the host's byte order and two reserved bytes), then the list:
a version and a flag word, then each pair as its encoded and decoded sizes, its name (an XDR string), its data type,
its element count and its value, until a pair whose encoded size is 0. XDR is big-endian and pads to 4 bytes.

Every count and length comes from the image, so each is bounded: a list holds at most MAX_PAIRS pairs, an array
MAX_ELEMENTS elements, a string MAX_STRING bytes, and lists nest at most MAX_DEPTH deep; a pair is read only within
its own encoded size. A list that breaks these is NvlistError, never a crash or an unbounded read."""

from __future__ import annotations

import struct

MAX_PAIRS = 4096
MAX_ELEMENTS = 65536
MAX_STRING = 4096
MAX_DEPTH = 16

# data types (include/sys/nvpair.h)
BOOLEAN, BYTE, INT16, UINT16, INT32, UINT32, INT64, UINT64, STRING = 1, 2, 3, 4, 5, 6, 7, 8, 9
BYTE_ARRAY, INT16_ARRAY, UINT16_ARRAY, INT32_ARRAY, UINT32_ARRAY, INT64_ARRAY, UINT64_ARRAY = range(10, 17)
STRING_ARRAY, HRTIME, NVLIST, NVLIST_ARRAY, BOOLEAN_VALUE, INT8, UINT8, BOOLEAN_ARRAY = range(17, 25)
INT8_ARRAY, UINT8_ARRAY, DOUBLE = 25, 26, 27

_SCALAR = {BYTE: ">i", INT16: ">i", UINT16: ">I", INT32: ">i", UINT32: ">I", INT64: ">q", UINT64: ">Q",
           HRTIME: ">q", BOOLEAN_VALUE: ">i", INT8: ">i", UINT8: ">I", DOUBLE: ">d"}
_ARRAY = {BYTE_ARRAY: None, INT16_ARRAY: ">i", UINT16_ARRAY: ">I", INT32_ARRAY: ">i", UINT32_ARRAY: ">I",
          INT64_ARRAY: ">q", UINT64_ARRAY: ">Q", BOOLEAN_ARRAY: ">i", INT8_ARRAY: ">i", UINT8_ARRAY: ">I"}


class NvlistError(ValueError):
    pass


class _Reader:
    def __init__(self, data: bytes, pos: int = 0, end: int | None = None):
        self.data, self.pos, self.end = data, pos, len(data) if end is None else end

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > self.end:
            raise NvlistError(f"runs past its end at {self.pos} (+{n})")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def u32(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def i32(self) -> int:
        return struct.unpack(">i", self.take(4))[0]

    def string(self) -> str:
        n = self.u32()
        if n > MAX_STRING:
            raise NvlistError(f"a string of {n} bytes (at most {MAX_STRING})")
        raw = self.take(n)
        self.take((4 - n % 4) % 4)
        return raw.decode("utf-8", "replace")


def unpack(data: bytes) -> dict:
    """A packed name-value list (with its 4-byte header) as a dict: names to values; a nested list is a dict, an
    array of lists a list of dicts, a BOOLEAN (present, no value) True."""
    if len(data) < 4:
        raise NvlistError("shorter than its header")
    if data[0] != 1:
        raise NvlistError(f"encoding {data[0]}, not XDR (1)")
    return _list(_Reader(data, 4), 0)


def _list(r: _Reader, depth: int) -> dict:
    if depth > MAX_DEPTH:
        raise NvlistError(f"lists nested more than {MAX_DEPTH} deep")
    r.i32()     # version
    r.u32()     # flags
    out: dict = {}
    for _ in range(MAX_PAIRS + 1):
        start = r.pos
        encoded, _decoded = r.i32(), r.i32()
        if encoded == 0:
            return out
        if encoded < 8 or start + encoded > r.end:
            raise NvlistError(f"a pair of {encoded} bytes at {start}")
        pair = _Reader(r.data, r.pos, start + encoded)
        name = pair.string()
        kind, count = pair.i32(), pair.i32()
        if not 0 <= count <= MAX_ELEMENTS:
            raise NvlistError(f"{name}: {count} elements")
        out[name] = _value(pair, kind, count, depth)
        r.pos = start + encoded if kind not in (NVLIST, NVLIST_ARRAY) else pair.pos
    raise NvlistError(f"more than {MAX_PAIRS} pairs")


def _value(r: _Reader, kind: int, count: int, depth: int):
    if kind == BOOLEAN:
        return True
    if kind in _SCALAR:
        fmt = _SCALAR[kind]
        return struct.unpack(fmt, r.take(struct.calcsize(fmt)))[0]
    if kind == STRING:
        return r.string()
    if kind == BYTE_ARRAY:
        raw = r.take(count)
        r.take((4 - count % 4) % 4)
        return raw
    if kind in _ARRAY:
        fmt = _ARRAY[kind]
        size = struct.calcsize(fmt)
        return [struct.unpack(fmt, r.take(size))[0] for _ in range(count)]
    if kind == STRING_ARRAY:
        return [r.string() for _ in range(count)]
    if kind == NVLIST:
        return _list(r, depth + 1)
    if kind == NVLIST_ARRAY:
        return [_list(r, depth + 1) for _ in range(count)]
    raise NvlistError(f"data type {kind}")
