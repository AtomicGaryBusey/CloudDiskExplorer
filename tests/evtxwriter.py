"""A small Windows event log (.evtx) writer for tests: chunks of records in binary XML, with any typed value.

Written from Joachim Metz's "Windows XML Event Log (EVTX)" format description (libevtx) and MS-EVEN6. Windows reads its
logs (wevtutil and Event Viewer): on Windows, test_evtx.py checks cdexp's reading of one against wevtutil's.
"""

from __future__ import annotations

import struct
import uuid
import zlib

STRING, ANSI, INT8, UINT8, INT16, UINT16, INT32, UINT32, INT64, UINT64 = range(1, 11)
FLOAT, DOUBLE, BOOL, BINARY, GUID, SIZET, FILETIME, SYSTEMTIME, SID, HEX32, HEX64 = range(11, 22)
BINXML, EVTXML, ARRAY = 0x21, 0x23, 0x80
WRITTEN = 133_800_000_000_000_000       # the first record's time, a FILETIME (2024-12-30); each later one is after it
FIRST = 4                               # the event's own values are numbered from here, after the System element's


def sub(number: int, kind: int):
    """Where a template takes its value `number` (the event's own start at FIRST)."""
    return ("sub", number, kind)


def data(name, *content):
    """A <Data Name="name"> element (no Name when None)."""
    return ("Data", [("Name", name)] if name is not None else [], list(content))


def text(value: str) -> tuple[int, bytes]:
    return STRING, value.encode("utf-16-le", "surrogatepass")


def u32(value: int) -> tuple[int, bytes]:
    return UINT32, struct.pack("<I", value)


class _Element:
    """Tokens written at `base`, an offset in the chunk: a name is written where it is first used. An element that is
    not in a template (`plain`) says nothing of what it depends on."""

    def __init__(self, names: dict, base: int, plain: bool = False):
        self.names, self.base, self.out, self.plain = names, base, bytearray(), plain

    def name(self, name: str) -> None:
        at = self.base + len(self.out) + 4
        if name in self.names:
            self.out += struct.pack("<I", self.names[name])
            return
        self.names[name], total = at, 0
        raw = name.encode("utf-16-le")
        for unit in struct.unpack(f"<{len(raw) // 2}H", raw):
            total = (total * 65599 + unit) & 0xFFFFFFFF
        self.out += struct.pack("<IIHH", at, 0, total & 0xFFFF, len(raw) // 2) + raw + b"\0\0"

    def content(self, item) -> None:
        if isinstance(item, str):
            raw = item.encode("utf-16-le")
            self.out += struct.pack("<BBH", 0x05, STRING, len(raw) // 2) + raw
        elif item[0] == "sub":
            self.out += struct.pack("<BHB", 0x0E, item[1], item[2])
        elif item[0] in ("more", "cdata"):      # a text that more content follows, and a CDATA section
            raw = item[1].encode("utf-16-le")
            self.out += (b"\x45\x01" if item[0] == "more" else b"\x07") + struct.pack("<H", len(raw) // 2) + raw
        elif item[0] == "pi":
            self.out += b"\x0a"
            self.name(item[1])
            raw = item[2].encode("utf-16-le")
            self.out += struct.pack("<BH", 0x0B, len(raw) // 2) + raw
        elif item[0] == "entity":
            self.out += b"\x09"
            self.name(item[1])
        elif item[0] == "char":
            self.out += struct.pack("<BH", 0x08, item[1])
        else:
            self.element(*item)

    def element(self, name: str, attributes, children) -> None:
        # an element whose one content is a value is left out when that is null, and repeated for an array's items
        depends = children[0][1] if len(children) == 1 and children[0][:1] == ("sub",) else 0xFFFF
        self.out += struct.pack("<B", 0x41 if attributes else 0x01)
        if not self.plain:
            self.out += struct.pack("<H", depends)
        size_at = len(self.out)
        self.out += bytes(4)
        self.name(name)
        if attributes:
            attributes_at = len(self.out)
            self.out += bytes(4)
            for n, (key, value) in enumerate(attributes):
                self.out += b"\x46" if n < len(attributes) - 1 else b"\x06"
                self.name(key)
                for part in value if isinstance(value, list) else [value]:
                    self.content(part)
            struct.pack_into("<I", self.out, attributes_at, len(self.out) - attributes_at - 4)
        if children:
            self.out += b"\x02"
            for child in children:
                self.content(child)
            self.out += b"\x04"
        else:
            self.out += b"\x03"
        struct.pack_into("<I", self.out, size_at, len(self.out) - size_at - 4)


def _system() -> tuple:
    return ("System", [], [
        ("Provider", [("Name", "cdexp-made")], []), ("EventID", [], ["7"]), ("Version", [], ["1"]),
        ("Level", [], ["4"]), ("Task", [], ["0"]), ("Opcode", [], ["0"]), ("Keywords", [], ["0x80000000000000"]),
        ("TimeCreated", [("SystemTime", sub(0, FILETIME))], []), ("EventRecordID", [], [sub(1, UINT64)]),
        ("Execution", [("ProcessID", sub(2, UINT32)), ("ThreadID", sub(3, UINT32))], []),
        ("Channel", [], ["Made"]), ("Computer", [], ["MADE-PC"])])


class Log:
    """`add` each record, then `bytes()`; `chunks` holds each chunk's bytes as they grow, to damage before that."""

    def __init__(self) -> None:
        self.chunks: list[bytearray] = []
        self.first: list[int] = []
        self.last_at: list[int] = []
        self._names: dict = {}
        self._templates: dict = {}
        self.next = 1

    def new_chunk(self, over: bytes = b"") -> None:
        """Start a chunk; the records are written over `over`, a chunk as it was before (see `bytes`)."""
        self.chunks.append(bytearray(512))
        self.first.append(self.next)
        self.last_at.append(0)
        self._names, self._templates = {}, {}

    def add(self, elements: list, values: list, template=None) -> int:
        """A record: `elements` after System, `values` as (type, bytes or None for null) from number FIRST.
        Records of one chunk with the same `template` (a name) share the first one's. A BINXML value is given as its
        elements, a list, or as a template's use of its own, (element, values, template)."""
        if not self.chunks:
            self.new_chunk()
        number, self.next = self.next, self.next + 1
        chunk = self.chunks[-1]
        start = len(chunk)
        written = WRITTEN + (number - 1) * 12_345_678
        given = [(FILETIME, struct.pack("<Q", written)), (UINT64, struct.pack("<Q", number)), u32(11), u32(22), *values]
        event = ("Event", [("xmlns", "http://schemas.microsoft.com/win/2004/08/events/event")],
                 [_system(), *elements])
        out = self._use(start + 24, event, given, number if template is None else template) + b"\0"
        out += bytes(-(len(out) + 28) % 8)
        size = len(out) + 28
        self.last_at[-1] = start
        chunk += struct.pack("<IIQQ", 0x2A2A, size, number, written) + out + struct.pack("<I", size)
        assert len(chunk) <= 0x10000, "call new_chunk() before a chunk is full"
        return number

    def _use(self, base: int, element: tuple, values: list, template) -> bytearray:
        """A template's use, written at `base` in the chunk."""
        guid = uuid.uuid5(uuid.NAMESPACE_DNS, str(template)).bytes_le
        out = bytearray(b"\x0f\x01\x01\x00\x0c\x01" + guid[:4])
        if template in self._templates:
            out += struct.pack("<I", self._templates[template])
        else:
            at = self._templates[template] = base + len(out) + 4
            body = _Element(self._names, at + 24 + 4)
            body.element(*element)
            out += struct.pack("<II16sI", at, 0, guid, len(body.out) + 5) + b"\x0f\x01\x01\x00" + body.out + b"\0"
        kinds, written = struct.pack("<I", len(values)), b""
        base += len(out) + 4 + 4 * len(values)
        for kind, value in values:
            if isinstance(value, tuple):
                value = bytes(self._use(base + len(written), *value)) + b"\0"
            elif isinstance(value, list):
                body = _Element(self._names, base + len(written), plain=True)
                body.out += b"\x0f\x01\x01\x00"
                for element in value:
                    body.element(*element)
                value = bytes(body.out) + b"\0"
            kinds += struct.pack("<HBB", len(value or b""), kind if value is not None else 0, 0)
            written += value or b""
        return out + kinds + written

    def bytes(self, under: dict | None = None) -> bytes:
        """The log. `under` maps a chunk's number to an older chunk's bytes, left past the end of its records."""
        out = bytearray(4096)
        struct.pack_into("<8sQQQIHHHH", out, 0, b"ElfFile\0", 0, max(0, len(self.chunks) - 1), self.next, 128, 1, 3,
                         4096, len(self.chunks))
        struct.pack_into("<I", out, 124, zlib.crc32(out[:120]))
        ends = [*self.first[1:], self.next]
        for n, body in enumerate(self.chunks):
            older = (under or {}).get(n, b"")
            chunk = bytearray(body + older[len(body):] + bytes(0x10000 - max(len(body), len(older))))
            struct.pack_into("<8sQQQQIIII", chunk, 0, b"ElfChnk\0", self.first[n], ends[n] - 1, self.first[n],
                             ends[n] - 1, 128, self.last_at[n], len(body), zlib.crc32(body[512:]))
            struct.pack_into("<I", chunk, 124, zlib.crc32(chunk[:120] + chunk[128:512]))
            out += chunk
        return bytes(out)
