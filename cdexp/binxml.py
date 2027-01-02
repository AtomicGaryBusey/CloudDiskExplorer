"""The binary XML of a Windows event log's (.evtx) records, as a tree of elements, templates and values.

dissect.eventlog (Fox-IT, AGPL-3.0-or-later) reads the elements. The rest is read here, as its own way loses or mixes
values in a chunk Windows reads: it keeps one template object for all the records that use it, with one place for each
value, so a value a template uses twice was given once, a value one record lacks was the record's before it, and an
event holding two parts of one template had the last one's values twice; it finds a template only where an earlier
record it could read holds it; and a value of a type it does not know shifted every value after it.

A template and a name are read from the chunk at the offset a record gives, wherever that is. In what an earlier use
of the chunk left (`checked`), that place may since have been written over, so a name must have its own hash.
"""

from __future__ import annotations

import io
import struct

from dissect.eventlog import bxml
from dissect.eventlog.bxml import BxmlTag, BxmlToken, BxmlType

from . import ansi, codepages
from .names import escape_lone_surrogates

ARRAY = 0x80
EVENT_XML = 0x23
MAX_NODES = 50_000              # elements and values read of one record, each use of a template counted ...
MAX_CHUNK_NODES = 1_000_000     # ... and of one 64 KiB chunk: templates in templates can multiply without end
MAX_TEXT = 4_000_000            # characters and array items given of one record, names too: one long name or value ...
MAX_CHUNK_TEXT = 16_000_000     # ... and of one chunk: can be used over and over
MAX_TOKENS = 250_000            # tokens and values read of one chunk: more than twice what 64 KiB can hold once
MAX_NAMES = 1 << 20             # bytes of names read of one chunk, which overlap where they are more than 64 KiB
CDATA, PI_TARGET, PI_DATA = 0x07, 0x0A, 0x0B       # tokens dissect.eventlog does not know
ENTITIES = {"lt": "<", "gt": ">", "amp": "&", "quot": '"', "apos": "'"}


class Value:
    """The place in a template of the value `number`."""

    __slots__ = ("number",)

    def __init__(self, number: int) -> None:
        self.number = number


class Instance:
    """One use of a template: its element, and this use's own values."""

    __slots__ = ("element", "values")

    def __init__(self, element, values: list) -> None:
        self.element, self.values = element, values


class _Attribute:
    """An attribute's name, as read_token gives it: its value follows."""

    __slots__ = ("name",)

    def __init__(self, name: str) -> None:
        self.name = name


class Fragment(list):
    """The elements of a value that is itself binary XML."""


def text_of(raw: bytes) -> str:
    """UTF-16 text; half a surrogate pair, which is no character, as \\uD800 (a backslash and its number)."""
    return escape_lone_surrogates(raw.decode("utf-16-le", "surrogatepass"))


class Reader(bxml.Bxml):
    """The records of one chunk. `unread` counts the values given as their bytes (see _value)."""

    def __init__(self, chunk: bytes) -> None:
        stream = io.BytesIO(chunk)
        super().__init__(stream, stream)        # offsets in a record are the chunk's: one stream for both
        self.stream, self.data_offset = stream, 0       # (the start of the record last read, past its header)
        self.templates: dict = {}               # offset -> its element
        self.checked_templates: dict = {}       # the same, read with `checked`
        self.names: dict = {}                   # offset -> (whether it has its own hash, its bytes' number, name)
        self.name_bytes = 0
        self.checked = False
        self.unread = 0
        self.guessed = 0                        # ANSI strings that are not UTF-8 (see _ansi)
        self.tokens_left = MAX_TOKENS
        self.nodes_left, self.text_left = MAX_CHUNK_NODES, MAX_CHUNK_TEXT       # of the chunk, and of the record:
        self.record_nodes, self.record_text = MAX_NODES, MAX_TEXT

    def record(self, offset: int, size: int, checked: bool = False):
        """The tree of the record at `offset`; raises for one that cannot be read."""
        self.checked = checked
        self.record_nodes, self.record_text = MAX_NODES, MAX_TEXT
        self.data_offset = offset + 24
        self.bxml_stream.seek(self.data_offset)
        out = self._fragment(offset + size - 4)
        if len(out) != 1 or not isinstance(out[0], (Instance, BxmlTag)):
            raise ValueError("not one event")
        return out[0]

    def spend(self, nodes: int, text: int) -> None:
        """Count what is given of a record, one that then fails as well; raises where it is too much."""
        self.nodes_left -= nodes
        self.record_nodes -= nodes
        self.text_left -= text
        self.record_text -= text
        if self.record_nodes < 0 or self.record_text < 0 or self.nodes_left < 0 or self.text_left < 0:
            raise ValueError("too many elements and values, or too much text, in one record or chunk")

    def _read_some(self, count: int) -> None:
        self.tokens_left -= count
        if self.tokens_left < 0:
            raise ValueError("too much binary XML for one chunk: its parts overlap")

    def _fragment(self, end: int) -> Fragment:
        out = Fragment()
        while self.bxml_stream.tell() < end:
            token = self.read_token()
            if token == BxmlToken.BXML_END:
                break
            if token != BxmlToken.BXML_FRAGMENT_HEADER:
                out.append(_content(token))
        if self.bxml_stream.tell() > end:
            raise ValueError("binary XML past the end of its record or value")
        return out

    # -- what dissect.eventlog's reader of elements calls -------------------------------------------------------------

    def read_token(self, template=None):
        self._read_some(1)
        stream = self.bxml_stream
        first = stream.read(1)
        if not first:
            raise EOFError("binary XML past the end of the chunk")
        kind = first[0] & 0x1F
        if kind == CDATA:
            return self._text()
        if kind == PI_TARGET:                   # <?name text?>, as an element named "?name"
            tag = BxmlTag("?" + self.read_name_from_stream())
            if (stream.read(1) or b"\0")[0] & 0x1F != PI_DATA:
                raise ValueError("a processing instruction without its text")
            tag.children.append(self._text())
            return tag
        stream.seek(-1, io.SEEK_CUR)
        return super().read_token(template)

    def _text(self) -> str:
        length, = struct.unpack("<H", self.bxml_stream.read(2))
        raw = self.bxml_stream.read(2 * length)
        if len(raw) != 2 * length:
            raise EOFError("a text past the end of the chunk")
        return text_of(raw)

    def read_value(self, flag_more: bool, template) -> str:
        """A literal text. What follows one marked `flag_more` (a value, an entity) is the element's next child:
        dissect.eventlog added it to the text, which a value cannot be."""
        kind = self.bxml_stream.read(1)
        if kind != b"\x01":
            raise ValueError("a literal text of another type")
        return self._text()

    def read_attribute(self, template) -> _Attribute:
        return _Attribute(self.read_name_from_stream())

    def _read_tag_and_attributes(self, flag_more: bool, template) -> BxmlTag:
        """An element's name and attributes; each attribute's value is the list of what it is made of."""
        stream, parts = self.bxml_stream, None
        tag = BxmlTag(self.read_name_from_stream())
        if flag_more:
            size, = struct.unpack("<I", stream.read(4))
            end = stream.tell() + size
            while stream.tell() < end:
                token = self.read_token(template)
                if isinstance(token, _Attribute):
                    if token.name in tag.attributes:
                        raise ValueError("an attribute given twice")
                    parts = tag.attributes[token.name] = []
                elif parts is None or not isinstance(token, (str, Value)):
                    raise ValueError("not an attribute's value")
                else:
                    parts.append(token)
        return tag

    def _read_children(self, template):
        while (token := self.read_token(template)) != BxmlToken.BXML_END_ELEMENT:
            yield _content(token)

    def read_name_from_stream(self) -> str:
        stream = self.bxml_stream
        offset = struct.unpack("<I", stream.read(4))[0]
        here = stream.tell()
        if offset not in self.names:
            stream.seek(offset)
            _next, told, length = struct.unpack("<IHH", stream.read(8))
            raw = stream.read(2 * length)
            if len(raw) != 2 * length:
                raise EOFError("a name past the end of the chunk")
            self.name_bytes += len(raw)
            if self.name_bytes > MAX_NAMES:
                raise ValueError("too many bytes of names for one chunk")
            self.names[offset] = told == _hash(raw), len(raw), text_of(raw)
        sound, size, name = self.names[offset]
        if self.checked and not sound:
            raise ValueError("a name written over")
        stream.seek(here + 8 + size + 2 if offset == here else here)
        return name

    def substitute_token_and_add_to_template(self, template) -> Value:
        number, _kind = struct.unpack("<HB", self.bxml_stream.read(3))
        return Value(number)

    def read_entity_reference(self, flag_more: bool, template) -> str:
        name = self.read_name_from_stream()
        return ENTITIES.get(name, f"&{name};")

    def read_char_reference(self) -> str:
        return text_of(self.bxml_stream.read(2))

    def read_template_instance(self) -> Instance:
        stream = self.bxml_stream
        _one, ident, offset = struct.unpack("<B4sI", stream.read(9))
        here = stream.tell()
        stream.seek(offset)
        _next, guid, size = struct.unpack("<I16sI", stream.read(24))
        if guid[:4] != ident:
            raise ValueError("another template where the record's should be")
        # a template read for one record is read again for a checked one, whose names must be checked too
        held = self.checked_templates if self.checked else self.templates
        if offset not in held:
            held[offset] = None                 # one that cannot be read, or holds itself
            elements = self._template()
            if len(elements) != 1 or not isinstance(elements[0], BxmlTag):
                raise ValueError("not one element in a template")
            held[offset] = elements[0]
        if held[offset] is None:
            raise ValueError("a template that cannot be read")
        stream.seek(here + 24 + size if offset == here else here)
        count = struct.unpack("<I", stream.read(4))[0]
        kinds = stream.read(4 * count)
        if len(kinds) != 4 * count:
            raise EOFError("more values than the chunk holds")
        self._read_some(count)
        return Instance(held[offset], [self._value(kind, size) for size, kind, _ in struct.iter_unpack("<HBB", kinds)])

    def _template(self) -> list:
        out = []
        while (token := self.read_token(True)) != BxmlToken.BXML_END:       # (True: an element in a template)
            if token != BxmlToken.BXML_FRAGMENT_HEADER:
                out.append(_content(token))
        return out

    # -- values -------------------------------------------------------------------------------------------------------

    def _value(self, kind: int, size: int):
        """A value, None for null. One that cannot be read as its type (a type not known, too few bytes) is given as
        text that names the type and has its bytes, and counted: the values after it are where their sizes say."""
        stream = self.bxml_stream
        at = stream.tell()
        if kind == BxmlType.BINXML:
            out = self._fragment(at + size) if size else None
            stream.seek(at + size)
            return out
        raw = stream.read(size)
        if len(raw) != size:
            raise EOFError("a value past the end of the chunk")
        if kind == BxmlType.NULL or not raw and kind not in (BxmlType.STRING, BxmlType.ANSITRING, BxmlType.BINARY):
            return [] if kind & ARRAY else None
        try:
            return self._array(kind & ~ARRAY, raw) if kind & ARRAY else self._one(kind, raw)
        except (EOFError, KeyError, ValueError, struct.error):
            self.unread += 1
            return f"<not read: type {kind:#04x}, bytes {raw.hex()}>"

    def _ansi(self, raw: bytes) -> str:
        """An ANSI string's text. The code page is the writing program's and is not recorded: UTF-8 where the bytes
        are valid UTF-8 (ASCII is), or else that of the disk's Windows (ansi.py). Those are counted here, and said by evtx.py."""
        try:
            return raw.decode()
        except UnicodeDecodeError:
            self.guessed += 1
            page = ansi.page()
            found, codec = page.found(), page.how()[0]
            return page.heard(codepages.text(raw, codec), codec, found["basis"] if found else "guessed")

    def _one(self, kind: int, raw: bytes):
        if kind in (BxmlType.STRING, EVENT_XML):
            return text_of(raw).rstrip("\0")
        if kind == BxmlType.ANSITRING:
            return self._ansi(raw.rstrip(b"\0"))
        return bxml.TYPE_READERS[kind](io.BytesIO(raw))

    def _array(self, kind: int, raw: bytes) -> list:
        if kind in (BxmlType.STRING, BxmlType.ANSITRING):       # each ends with a NUL
            parts = raw.decode("utf-16-le", "surrogatepass").split("\0") if kind == BxmlType.STRING else raw.split(b"\0")
            parts = parts if parts[-1] else parts[:-1]
            return [escape_lone_surrogates(p) if kind == BxmlType.STRING else self._ansi(p) for p in parts]
        if kind in (BxmlType.NULL, BxmlType.BINARY):
            raise ValueError("no array of these: an item has no size")
        read, stream, out = bxml.TYPE_READERS[kind], io.BytesIO(raw), []
        while stream.tell() < len(raw):
            out.append(read(stream))
        return out


def _content(token):
    """`token`, where it can stand in an element. Any other there (a closing token out of its place) is damage: its
    number was otherwise given as one of the event's values."""
    if not isinstance(token, (str, Value, Instance, BxmlTag)):
        raise ValueError("not an element's content")
    return token


def _hash(raw: bytes) -> int:
    """A name's hash, as Windows writes it beside the name."""
    total = 0
    for unit in struct.unpack(f"<{len(raw) // 2}H", raw):
        total = (total * 65599 + unit) & 0xFFFFFFFF
    return total & 0xFFFF
