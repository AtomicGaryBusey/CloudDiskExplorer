"""Android Binary XML (ABX): how Android 12 and later store many of its XML files (settings_global.xml,
packages.xml, ...). Read from the layout AOSP's BinaryXmlSerializer and BinaryXmlPullParser define
(frameworks/base/core/java/com/android/internal/util/, Apache 2.0). Checked against a phone's own files: Android
14's settings_global.xml, settings_secure.xml, settings_system.xml and packages.xml on a Pixel 7a (Josh Hickman's
image on Digital Corpora; tests/test_abx.py).

The file starts with "ABX\\0". Then tokens, each one byte: the low four bits the token (START_DOCUMENT 0,
END_DOCUMENT 1, START_TAG 2, END_TAG 3, TEXT 4 ... DOCDECL 10, ATTRIBUTE 15), the high four the type of what follows
(null, a string, an interned string, bytes as hex or base64, int, int as hex, long, long as hex, float, double, true,
false). Numbers are big-endian. A string is a 16-bit length and modified UTF-8; an interned string is a 16-bit index
into the strings seen so far, or 0xFFFF and a new string, which takes the next index. Tag and attribute names are
interned strings."""

import base64
import struct

MAGIC = b"ABX\x00"
START_DOCUMENT, END_DOCUMENT, START_TAG, END_TAG, TEXT = 0, 1, 2, 3, 4
ATTRIBUTE = 15
(T_NULL, T_STRING, T_INTERNED, T_HEX, T_BASE64, T_INT, T_INT_HEX, T_LONG, T_LONG_HEX, T_FLOAT, T_DOUBLE, T_TRUE,
 T_FALSE) = range(1, 14)
MAX_TOKENS = 4_000_000          # a file of 1-byte tokens is capped by its size; this bounds the work anyway


class AbxError(Exception):
    pass


def is_abx(data: bytes) -> bool:
    return data[:4] == MAGIC


class _Reader:
    def __init__(self, data: bytes):
        self.data, self.at, self.table = data, 4, []

    def take(self, n: int) -> bytes:
        if self.at + n > len(self.data):
            raise AbxError(f"cut short at byte {self.at} (wanted {n} more)")
        piece = self.data[self.at:self.at + n]
        self.at += n
        return piece

    def unpack(self, fmt: str):
        return struct.unpack(fmt, self.take(struct.calcsize(fmt)))[0]

    def utf(self) -> str:
        # modified UTF-8: NUL as C0 80 and characters past U+FFFF as surrogate pairs; Python's UTF-8 with
        # surrogatepass reads both apart from C0 80, mended first
        raw = self.take(self.unpack(">H")).replace(b"\xc0\x80", b"\x00")
        try:
            return raw.decode("utf-8", "surrogatepass").encode("utf-16", "surrogatepass").decode("utf-16")
        except UnicodeError:            # not modified UTF-8, or a lone surrogate: shown with replacement characters
            return raw.decode("utf-8", "replace")

    def interned(self) -> str:
        index = self.unpack(">H")
        if index == 0xFFFF:
            text = self.utf()
            self.table.append(text)
            return text
        if index >= len(self.table):
            raise AbxError(f"interned string {index} not defined (only {len(self.table)} so far)")
        return self.table[index]

    def value(self, kind: int):
        """A value as abx2xml writes it into text."""
        if kind == T_NULL:
            return None
        if kind == T_STRING:
            return self.utf()
        if kind == T_INTERNED:
            return self.interned()
        if kind in (T_HEX, T_BASE64):
            raw = self.take(self.unpack(">H"))
            return raw.hex() if kind == T_HEX else base64.b64encode(raw).decode("ascii")
        if kind == T_INT:
            return str(self.unpack(">i"))
        if kind == T_INT_HEX:
            return format(self.unpack(">I"), "x")
        if kind == T_LONG:
            return str(self.unpack(">q"))
        if kind == T_LONG_HEX:
            return format(self.unpack(">Q"), "x")
        if kind == T_FLOAT:
            return repr(self.unpack(">f"))
        if kind == T_DOUBLE:
            return repr(self.unpack(">d"))
        if kind in (T_TRUE, T_FALSE):
            return "true" if kind == T_TRUE else "false"
        raise AbxError(f"unknown value type {kind} at byte {self.at - 1}")


def events(data: bytes):
    """("start", tag, {attribute: text}), ("end", tag) and ("text", text), in file order. An attribute's value is
    text as abx2xml would write it (numbers in decimal, or hex where stored as hex; booleans true and false)."""
    if not is_abx(data):
        raise AbxError("not Android Binary XML (no ABX\\0 magic)")
    r = _Reader(data)
    tag, attributes = None, {}
    for _ in range(MAX_TOKENS):
        if r.at >= len(data):
            break
        byte = r.take(1)[0]
        token, kind = byte & 0x0F, byte >> 4
        if token == ATTRIBUTE:
            name = r.interned()
            if tag is None:
                raise AbxError(f"attribute {name!r} outside a start tag at byte {r.at}")
            attributes[name] = r.value(kind)
            continue
        if tag is not None:
            yield "start", tag, attributes
            tag, attributes = None, {}
        if token == START_TAG:
            tag = r.interned()
        elif token == END_TAG:
            yield "end", r.interned()
        elif token == END_DOCUMENT:
            return
        else:
            text = r.value(kind)
            if token == TEXT and text:
                yield "text", text
    else:
        raise AbxError(f"more than {MAX_TOKENS} tokens")
    if tag is not None:
        yield "start", tag, attributes
