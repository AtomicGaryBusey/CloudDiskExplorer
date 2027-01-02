"""A registry hive's cells as Windows reads them, on dissect.regf's structures.

dissect.regf parses the hive's records; what they hold is decoded here, because its readings differ from what the
registry API gives for the same hive (compared key by key on Windows 11, docs/research-log.md 89):

- a string (REG_SZ, REG_EXPAND_SZ) is UTF-16: dissect.regf reads one whose first character has a high byte as 8-bit
  text, so a Chinese or Japanese value came out as other characters. Some programs do write 8-bit text into one, which
  Windows then shows as such characters. Text of 16 or more bytes that are all printable ASCII is read as 8-bit; from 8
  bytes if its length is odd. It is the one place this differs from Windows, and a note gives Windows' reading
  (ascii_text); where the bytes only may be 8-bit text, the value is Windows' and the note gives the text (eight_bit);
- a name stored as 8-bit characters is Latin-1, never UTF-8 (`Ã©` is not `é`), and one holding half of a surrogate
  pair is still a name (written \\uD83D, see names.py);
- the default value has no name, and is not a value named "(Default)";
- a number of the wrong size is an error, not zero or its first bytes.

What a damaged hive no longer holds is counted: each key keeps `problems`, and every one also goes to the hive's own
notes (registry.lookup_notes), so an unreadable subkey or value costs itself and never the rest of its key.
"""

from __future__ import annotations

import bisect
import io
import re
import struct
import unicodedata
from functools import cached_property

from dissect.regf import regf

from . import ansi, codepages, registry
from .bounded import Capped, Distinct
from .names import decode_utf16

BIG_SEGMENT = registry.BIG_SEGMENT  # bytes of a big value in each of its segments
NUMBERS = {4: ("<I", 4), 5: (">I", 4), 11: ("<Q", 8)}       # REG_DWORD, REG_DWORD_BIG_ENDIAN, REG_QWORD
NO_CELL = (0, 0xFFFFFFFF)           # where a record names no cell
MAX_REASONS = 3                     # reasons given in one note
MAX_PROBLEMS = 100                  # notes kept of one key
MAX_EMPTY_LISTS = 100_000           # lists of subkeys that name none, looked at in one hive: Windows writes none
MAX_UNREAD = 100_000                # records of one key that cannot be read before the rest of its list is left
KEY_CELL, VALUE_CELL = 80, 24       # the least bytes of a key's cell and of a value's: a hive has room for no more
SHORT_VALUE = 20 + 256              # bytes of a value's record read first: more only for a longer name
RECORD = 76 + 65535                 # the most bytes of a key's record, its name with it (a value's is shorter)


def _reason(exc: Exception) -> str:
    if isinstance(exc, regf.Error):
        return str(exc)
    return f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__


def _name(blob: bytes, eight_bit: bool) -> str:
    return blob.decode("latin-1") if eight_bit else decode_utf16(blob[:len(blob) // 2 * 2])


class _Unread:
    """Records that could not be read: how many, and the first reasons."""

    def __init__(self):
        self.count, self.reasons = 0, Capped(MAX_REASONS)

    def add(self, exc: Exception) -> None:
        self.count += 1
        self.reasons.add(_reason(exc))

    def text(self, what: str) -> str:
        return f"{self.count} of its {what} cannot be read ({'; '.join(self.reasons)})"


def _terminator(data: bytes) -> int:
    """Where the first UTF-16 NUL of `data` is, or the end of its whole characters."""
    at = data.find(b"\0\0")
    while at & 1 and at != -1:
        at = data.find(b"\0\0", at + 1)
    return at if at != -1 else len(data) // 2 * 2


ASCII_TEXT = re.compile(rb"[\x20-\x7e]+")    # no tab or line end: they are the high bytes of Hindi, Punjabi and Malayalam
# ... and with them, but never beside single characters, as those languages' UTF-16 has them
ASCII_LINES = re.compile(rb"[\t\r\n]*[\x20-\x7e]{2,}(?:[\t\r\n]+[\x20-\x7e]{2,})*[\t\r\n]*")
PRINTABLE = re.compile(rb"[\t\n\r\x20-\x7e\x80-\xff]+")
SURE_ASCII = 16                     # bytes of printable ASCII that are 8-bit text whatever their end
SURE_ASCII_ODD = 8                  # and where the value's length is odd, which UTF-16's never is
NOTED_ASCII = 4                     # bytes from which a note gives the other reading


def _utf16(kind: int, data: bytes) -> tuple[str | list[str], str | None]:
    """(a string's or a list of strings' text as Windows reads it, what of its bytes that leaves out or None)."""
    if kind == 7:
        text = data[:len(data) // 2 * 2].decode("utf-16-le", "surrogatepass")
        # every string, the empty ones between others too (PendingFileRenameOperations marks a deletion with one). At
        # the end, one NUL ends the last string, one the list, and one more is an empty last string; more only pad
        body = text.rstrip("\0")
        nuls = len(text) - len(body)
        parts = body.split("\0") if body else []
        if body and nuls == 3:
            parts.append("")
        shown = [decode_utf16(p.encode("utf-16-le", "surrogatepass")) for p in parts]
        why = "an odd byte follows the text" if len(data) % 2 and data[-1] else None
        if nuls > (3 if body else 2):
            why = "; ".join(filter(None, (why, f"{nuls} NULs end the list: padding, or empty strings at its end")))
    else:
        end = _terminator(data)
        text = data[:end].decode("utf-16-le", "surrogatepass")
        shown, left = decode_utf16(data[:end]), data[end:]
        why = f"{len(left)} bytes follow the text" if left.strip(b"\0") else None
    if any(0xD800 <= ord(c) <= 0xDFFF for c in text):
        why = "; ".join(filter(None, (why, "not valid UTF-16: half a surrogate pair is written \\uXXXX")))
    return shown, why


def ascii_text(kind: int, data: bytes) -> str | list[str] | None:
    """The 8-bit text a program stored in a string value, or None where it is read as UTF-16: text of 16 or more bytes
    that are all printable ASCII is read as 8-bit; from 8 bytes if its length is odd. The NULs at the end are no part of
    the text, but count in the length.

    Windows 10 stores such text itself, with an end that fits UTF-16 too. The limits are measured on the hives of four
    Windows images and on real Chinese and Japanese strings (docs/research-log.md 89)."""
    text = data.rstrip(b"\0")
    if len(text) < (SURE_ASCII_ODD if len(data) % 2 else SURE_ASCII) or not ASCII_TEXT.fullmatch(text):
        return None
    return [text.decode("ascii")] if kind == 7 else text.decode("ascii")


def _rids(kind: int, data: bytes) -> str | None:
    """A note on a key's default value whose bytes are as many account numbers (RIDs) as its type says, or None: SAM's
    Aliases\\Members keys keep the count of an account's groups where the type goes, so the number of one group says
    REG_SZ, and as text is one letter (544, the Administrators, is U+0220). Only of default values: one Greek or
    Russian letter has the same bytes."""
    if len(data) != 4 * kind:
        return None
    numbers = [n for (n,) in struct.iter_unpack("<I", data)]
    if not all(500 <= n < 0x2000 for n in numbers):
        return None
    return f"its bytes may be 32-bit numbers, not text: {', '.join(map(str, numbers))}"


def _of_page(data: bytes, text: bytes) -> bool:
    """Whether these bytes with one NUL after them are words in the code page of the disk's Windows, such as Russian ones, which have hardly any ASCII, and no
    UTF-16: their number is odd, or as UTF-16 they have characters that no text has."""
    if len(data) % 2 == 0 and not any(unicodedata.category(c) in ("Co", "Cn", "Cs") for c in data.decode("utf-16-le", "surrogatepass")):
        return False
    pages = ansi.page().found()
    if not pages:
        return False
    try:
        words = text.decode(codepages.number(pages["ansi"]))
    except ValueError:
        return False
    return 2 * sum(c.isalpha() for c in words) >= len(words) and all(c.isprintable() or c in "\t\r\n" for c in words)


def _read_as(parts: list[bytes]) -> tuple[list[str], str]:
    """(texts in the disk's code page, what to say of that)."""
    if all(p.isascii() for p in parts):
        return [p.decode("ascii") for p in parts], ""
    pages = ansi.page().found()
    if not pages:
        return [codepages.text(p, ansi.GUESS) for p in parts], " (read as Windows-1252)"
    codec = codepages.number(pages["ansi"])
    return [codepages.text(p, codec) for p in parts], f" (read as {codec}, " + ("the code page of the disk's Windows)" if pages["basis"] == "system" else "a guess)")


def _maybe(kind: int, data: bytes) -> tuple[str, list[bytes]] | None:
    """(what may be 8-bit text in a string value read as UTF-16, that text or those of a list), or None."""
    text = data.rstrip(b"\0")
    if kind == 7:
        parts = text.split(b"\0")
        if len(text) >= NOTED_ASCII and all(map(ASCII_LINES.fullmatch, parts)):
            return "its bytes", parts
        # a list of both kinds: UTF-16 strings, and one of 8-bit text that reads as other characters
        units = data[:len(data) // 2 * 2].decode("utf-16-le", "surrogatepass").rstrip("\0").split("\0")
        parts = [t for t in (u.encode("utf-16-le", "surrogatepass").rstrip(b"\0") for u in units)
                 if len(t) >= NOTED_ASCII and ASCII_LINES.fullmatch(t)]
        return ("the bytes of some of its strings", parts) if parts else None
    if len(text) >= NOTED_ASCII and (ASCII_LINES.fullmatch(text) or len(data) == len(text) + 1 and
                                     PRINTABLE.fullmatch(text) and (2 * sum(b < 0x80 for b in text) >= len(text) or _of_page(data, text))):
        return "its bytes", [text]
    # with other bytes after its NUL, and no UTF-16 one
    head = text.partition(b"\0")[0]
    if len(head) >= SURE_ASCII_ODD and _terminator(data) == len(data) // 2 * 2 and ASCII_LINES.fullmatch(head):
        return "its bytes", [head]
    return None


def eight_bit(kind: int, data: bytes, default: bool = False) -> str | None:
    """A note on a string that can be read as 8-bit text and as UTF-16, with the reading that is not its value: what a
    Windows program reads (ascii_text), or the text its bytes may be. Or None. `default`: it is its key's default value
    (_rids)."""
    if kind not in (1, 2, 7):
        return None
    if default and (numbers := _rids(kind, data)):
        return numbers
    if ascii_text(kind, data) is not None:
        read = _utf16(kind, data)[0]
        part = read[:200] if isinstance(read, str) else [t[:200] for t in read[:20]]
        return (f"stored as 8-bit text, not UTF-16: a Windows program reads {part!r}"
                + ("" if part == read else " (and more)"))
    if not (found := _maybe(kind, data)):
        return None
    what, parts = found
    texts, said = _read_as([p[:200] for p in parts[:20]])
    return (f"{what} may be 8-bit text, not UTF-16: {texts if kind == 7 else texts[0]!r}"
            + (" (and more)" if len(parts) > 20 or any(len(p) > 200 for p in parts) else "")
            + said)


def decode(kind: int, data: bytes, default: bool = False) -> tuple[int | str | list[str] | bytes, str | None]:
    """(a value's data as its type says, what of its bytes that leaves out or None). ValueError when the bytes are
    not a value of that type."""
    if kind in NUMBERS:
        form, size = NUMBERS[kind]
        if len(data) != size:
            raise ValueError(f"a {registry.TYPES[kind]} of {len(data)} bytes, not {size}"
                             + (f": {data[:16].hex(' ')}{' ...' if len(data) > 16 else ''}" if data else ""))
        return struct.unpack(form, data)[0], None
    if kind not in (1, 2, 7):
        return data, None
    text, why = _utf16(kind, data)
    stored = ascii_text(kind, data)
    if stored is not None:
        text, why = stored, None            # only NULs follow it
    return text, "; ".join(filter(None, (why, eight_bit(kind, data, default)))) or None


class KeyValue(regf.KeyValue):
    """A value: `name` ("" for the key's default value), `data` its bytes, `value` as its type says, and `problem`,
    what of its bytes the hive no longer holds."""

    key_name = ""                   # its key's, for the hive's notes: set by KeyNode.values

    def __init__(self, hive, data: bytes):
        regf.Cell.__init__(self, hive, data)
        blob = data[len(self.__struct__):][:self.cell.NameLength]
        self.default = self.cell.NameLength == 0
        self.name = _name(blob, regf.VALUE.COMP_NAME in self.cell.Flags)
        self.notes: list[str] = []
        self.cut_name = len(blob) < self.cell.NameLength
        self.doubt: str | None = None       # what is odd about the cell of its data (known once `data` is read)

    @cached_property
    def is_big_value(self) -> bool:
        return self.hive.version > 3 and BIG_SEGMENT < self.cell.DataLength < 0x80000000    # 1.4 too, as Windows does

    @cached_property
    def data(self) -> bytes:
        size = self.size
        if self.cell.DataLength & 0x80000000:
            return struct.pack("<I", self.cell.Data)[:size]
        if not size:
            return b""
        if not self.is_big_value:
            allocated, length = self.hive._cell_at(self.cell.Data)
            data = self.hive.fh.read(min(length, size))
            self.doubt = ("its data's cell has a size no cell has: damaged, or no cell at all"
                          if (length + 4) % 8 else
                          None if allocated else "its data is in a cell marked free, so it may be another's")
            return data
        record = self.hive.cell_data(self.cell.Data)
        if record[:2] != b"db" or len(record) < 8:
            raise regf.Error("its big-data record is damaged")
        count, where = struct.unpack_from("<HI", record, 2)
        segments, parts, held = self.hive.cell_data(where), [], 0
        for (segment,) in struct.iter_unpack("<I", segments[:min(count, len(segments) // 4) * 4]):
            if held >= size:
                break
            try:
                part = self.hive._cell_data(segment, BIG_SEGMENT)[1]
            except Exception:
                break                       # what follows a lost segment has no known place: the data ends here
            parts.append(part)
            held += len(part)
            if len(part) < BIG_SEGMENT:
                break                       # nor does what follows a short one: only the last can be short
            if held > self.hive.length:     # crafted: segments named again and again
                raise regf.Error("its big-data segments hold more than the hive")
        return b"".join(parts)[:size]

    @property
    def problem(self) -> str | None:
        if self.size > len(self.data):
            return f"only {len(self.data)} of its {self.size} bytes are in the hive"
        if self.doubt:
            return self.doubt
        if not self.cell.DataLength and self.cell.Data not in NO_CELL:
            return "its length is 0, but it names a data cell: damaged or altered"
        return None

    @cached_property
    def value(self) -> int | str | list[str] | bytes:
        """Its data as its type says. What is wrong with it, or why it cannot be read, is noted on the hive too: not
        every analysis reads values through registry.values()."""
        try:
            found = decode(self.type, self.data)[0]
        except Exception as exc:
            self.note(f"cannot be read ({exc})")
            raise
        for text in filter(None, (self.problem, eight_bit(self.type, self.data, self.default))):
            self.note(text)
        return found

    def note(self, text: str) -> None:
        name = f"value {registry._short_repr(self.name)}" if self.name else "the default value"
        text = f"key {registry._short_repr(self.key_name)}: {name}" + (" " if text.startswith("cannot") else ": ") + text
        if text not in self.notes:
            self.notes.append(text)
            registry._note(self, None, text)


class _Subkeys:
    """A key's subkeys, from its list (li, lf, lh, or ri: a list of those)."""

    def __init__(self, key: KeyNode):
        self.key, self.hive, self.count = key, key.hive, key.cell.SubKeyCounts[regf.STABLE]

    def __bool__(self) -> bool:
        return True

    def _entries(self, offset: int, lost: list, root: bool = True):
        """The cell offsets a list names. A list that is damaged is said in `lost`."""
        try:
            allocated, length = self.hive._cell_at(offset)
            data = self.hive.fh.read(min(length, 4))
            step = {b"li": 4, b"lf": 8, b"lh": 8, **({b"ri": 4} if root else {})}.get(data[:2])
            if step is None or len(data) < 4:
                raise regf.Error(f"no subkey list at {offset:#x}")
        except Exception as exc:
            lost.append(f"a subkey list cannot be read ({_reason(exc)})")
            return
        if not allocated:
            lost.append("a list of its subkeys is in a cell marked free, so it may be another's")
        count = int.from_bytes(data[2:4], "little")
        room = (length - 4) // step
        if count > room:
            lost.append(f"a subkey list of {count} has room for {room}")
        data += self.hive.fh.read(step * min(count, room))      # no more: its cell can be the whole hive
        room = (len(data) - 4) // step
        for i in range(min(count, room)):
            entry, = struct.unpack_from("<I", data, 4 + step * i)
            if data[:2] == b"ri":
                named = False
                for sub in self._entries(entry, lost, False):
                    named = True
                    yield sub
                if not named:       # no key comes of it, so nothing that counts keys counts it
                    self.hive.empty_lists += 1
                    if self.hive.empty_lists > MAX_EMPTY_LISTS:
                        lost.append(f"more than {MAX_EMPTY_LISTS} lists of subkeys in this hive name none: those of this key "
                                    f"after such a one are not looked at")
                        break
            else:
                yield entry

    def __iter__(self):
        key, lost, unread, listed, free, strays, unsorted, last = self.key, [], _Unread(), 0, 0, 0, 0, b""
        room = self.hive.length // KEY_CELL
        try:
            for offset in self._entries(key.cell.SubKeyLists[regf.STABLE], lost):
                if listed >= room or unread.count >= MAX_UNREAD:      # crafted: lists naming the same cells again and again
                    lost.append(f"its lists name more subkeys than {'the hive has room for' if listed >= room else 'can be read'}"
                                f": those after the first {listed} are not looked at")
                    break
                listed += 1
                try:
                    sub = self.hive.cell(offset)
                    if not isinstance(sub, KeyNode):
                        raise regf.Error(f"no key at {offset:#x}")
                except Exception as exc:
                    unread.add(exc)
                    continue
                free += not sub.allocated
                strays += sub.cell.Parent != key.offset
                if sub.order < last:
                    unsorted += 1
                else:
                    last = sub.order
                yield sub
            else:
                if listed != self.count:
                    lost.append(f"its record counts {self.count} subkeys, its list names {listed}")
        finally:                            # also when the caller stops early
            if unread.count:
                lost.append(unread.text("subkeys"))
            if free:
                lost.append(f"{free} of its subkeys are in cells marked free")
            if strays:
                lost.append(f"{strays} of its subkeys name another key as their parent (a loop, or damage)")
            if unsorted:
                lost.append(f"{unsorted} of its subkeys are out of order in its list (their names damaged or altered, or "
                            f"written by other software than Windows): Windows 11 drops such keys as it loads a hive")
            for text in lost:
                key.lost(text)

    def subkey(self, name: str):
        return next((k for k in self if registry.fold(k.name) == registry.fold(name)), None)


class KeyNode(regf.KeyNode):
    offset = None                   # its cell's, and whether that is allocated: set by Hive.cell
    allocated = True

    def __init__(self, hive, data: bytes):
        regf.Cell.__init__(self, hive, data)
        self._cache = {}
        self.problems = Distinct(MAX_PROBLEMS)
        blob = data[len(self.__struct__):][:self.cell.NameLength]
        self.name = _name(blob, regf.KEY.COMP_NAME in self.cell.Flags)
        # what its parent's list is sorted by: the name's UTF-16 units, upper-cased as Windows does
        units = _name(blob, True) if regf.KEY.COMP_NAME in self.cell.Flags else \
            blob[:len(blob) // 2 * 2].decode("utf-16-le", "surrogatepass")
        self.order = registry.fold(units).encode("utf-16-be", "surrogatepass")
        if len(blob) < self.cell.NameLength:
            self.lost("its name is cut short")

    def lost(self, text: str) -> None:
        """Something of this key that cannot be read: kept on it, and among the hive's notes."""
        said = self.problems.values
        if text in said:
            return
        if not self.problems.add(text):
            text = f"more of it is damaged than these {MAX_PROBLEMS} notes say"
            if text in said:
                return
            said[text] = None
        registry._note(self, None, f"key {self.name!r}: {text}")

    @cached_property
    def class_name(self) -> str | None:
        if self.cell.Class == 0xFFFFFFFF or not self.cell.ClassLength:
            return None
        try:
            blob = self.hive.cell_data(self.cell.Class)[:self.cell.ClassLength]
        except Exception as exc:
            self.lost(f"its class name cannot be read ({_reason(exc)})")
            return None
        return _name(blob, False)

    @cached_property
    def _subkey_list(self) -> _Subkeys | None:
        if not self.cell.SubKeyCounts[regf.STABLE]:
            if self.cell.SubKeyLists[regf.STABLE] not in NO_CELL:
                self.lost("its record counts no subkeys, but names a list of them: damaged or altered, and subkeys may be "
                          "missing here")
            return None
        return _Subkeys(self)

    def value_entries(self) -> int:
        """How many entries the list of its values holds, of those its record counts; 0 where it cannot be read."""
        count = self.cell.ValueList.Count
        try:
            return min(count, self.hive._cell_at(self.cell.ValueList.List)[1] // 4) if count else 0
        except Exception:
            return 0

    def values(self, most: int | None = None):
        """Its values: of `most` entries of its list where given, those that cannot be read among them."""
        count = self.cell.ValueList.Count
        if not count:
            if self.cell.ValueList.List not in NO_CELL:
                self.lost("its record counts no values, but names a list of them: damaged or altered, and values may be "
                          "missing here")
            return
        try:
            allocated, data = self.hive._cell_data(self.cell.ValueList.List, 4 * count)
        except Exception as exc:
            self.lost(f"its {count} values cannot be read ({_reason(exc)})")
            return
        if not allocated:
            self.lost("its list of values is in a cell marked free, so it may be another's")
        room = len(data) // 4
        if count > room:
            self.lost(f"its record counts {count} values, its list has room for {room}")
        unread, free, listed = _Unread(), 0, min(count, room)
        try:
            for i, (offset,) in enumerate(struct.iter_unpack("<I", data[:4 * listed])):
                if i == most:
                    break
                if i >= self.hive.length // VALUE_CELL or unread.count >= MAX_UNREAD:       # crafted, as in _Subkeys
                    self.lost(f"its list names {listed} values, more than the hive has room for or than can be read: "
                              f"those after the first {i} are not looked at")
                    break
                try:
                    allocated, record = self.hive._cell_data(offset, SHORT_VALUE)
                    if len(record) == SHORT_VALUE and int.from_bytes(record[2:4], "little") > SHORT_VALUE - 20:
                        record = self.hive._cell_data(offset, RECORD)[1]
                    value = KeyValue(self.hive, record)
                except Exception as exc:
                    unread.add(exc)
                    continue
                value.key_name = self.name
                free += not allocated
                if value.cut_name:
                    self.lost(f"the name of its value {value.name[:100]!r} is cut short")
                yield value
        finally:
            if unread.count:
                self.lost(unread.text("values"))
            if free:
                self.lost(f"{free} of its values are in cells marked free")


class Hive(regf.RegistryHive):
    empty_lists = 0                 # lists of subkeys met that name none

    def __init__(self, data):
        self.length = len(data)
        self._bins = [(at, at + size) for at, size in hive_bins(data)[0]]
        super().__init__(io.BytesIO(data))
        if not isinstance(self._root, KeyNode):
            raise regf.Error("its root cell is not a key")

    def _cell_at(self, offset: int) -> tuple[bool, int]:
        """(whether the cell at `offset` is allocated, the length of its data), with `fh` where its data starts."""
        at = self._hbin_offset + offset
        if offset < 0 or at + 4 > self.length:
            raise regf.Error(f"cell {offset:#x} is outside the hive")
        i = bisect.bisect_right(self._bins, at, key=lambda b: b[0]) - 1
        start, end = self._bins[i] if i >= 0 and at < self._bins[i][1] else (None, self.length)   # None: a lost bin
        if offset % 8 or start is not None and at < start + 32:
            raise regf.Error(f"no cell can be at {offset:#x}")
        self.fh.seek(at)
        size = int.from_bytes(self.fh.read(4), "little", signed=True)
        if abs(size) < 8:
            raise regf.Error(f"cell {offset:#x} has a bad size, {size}")
        return size < 0, min(abs(size), end - at) - 4       # a cell never runs past its bin

    def _cell_data(self, offset: int, most: int = registry.MAX_HIVE) -> tuple[bool, bytes]:
        """(whether a cell is allocated, its data: at most `most` bytes, as a crafted one can be the whole hive)."""
        allocated, length = self._cell_at(offset)
        return allocated, self.fh.read(min(length, most))

    def cell(self, offset: int):
        allocated, data = self._cell_data(offset, RECORD)
        if data[:2] != KeyNode.__signature__:
            if data[:2] not in regf._CELL_CLASSES:
                raise regf.Error(f"no record at {offset:#x}")
            return self.parse_cell_data(data)
        node = KeyNode(self, data)
        node.offset, node.allocated = offset, allocated
        return node


def hive_bins(data) -> tuple[list[tuple[int, int]], list[int]]:
    """([(where a hive bin starts, its size)], [where a page starts that belongs to none])."""
    base = registry.BASE_BLOCK
    end = min(len(data), base + struct.unpack_from("<I", data, 40)[0])
    at, found, lost = base, [], []
    while at + 32 <= end:
        signature, offset, size = struct.unpack_from("<4sII", data, at)
        if signature == b"hbin" and offset == at - base and size and not size % 4096:
            found.append((at, size))
            at += size
        else:
            lost.append(at)
            at += 4096
    return found, lost


def bin_problems(data) -> list[str]:
    """What the hive's own layout says is missing: a file shorter than its header says, and hive bins whose header is
    not one (cut, zeroed or overwritten)."""
    end = registry.BASE_BLOCK + struct.unpack_from("<I", data, 40)[0]
    out = []
    if end > len(data):
        out.append(f"the hive is cut short: its header says {end} bytes, and {len(data)} are here; keys and values "
                   f"past them are lost")
    lost = hive_bins(data)[1]
    if lost:
        out.append(f"{len(lost)} page(s) of the hive are in no valid hive bin (the first at byte {lost[0]}): damaged, "
                   f"and the keys and values in them may be lost")
    return out
