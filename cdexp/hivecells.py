"""A registry hive's cells as Windows reads them, on dissect.regf's structures.

dissect.regf parses the hive's records; what they hold is decoded here, because its readings differ from what the
registry API gives for the same hive (compared key by key on Windows 11, docs/research-log.md 89):

- a string (REG_SZ, REG_EXPAND_SZ) is UTF-16: dissect.regf reads one whose first character has a high byte as 8-bit
  text, so a Chinese or Japanese value came out as other characters. Some programs do write 8-bit text into one, which
  Windows then shows as such characters. Where the bytes are long enough ASCII and do not end as UTF-16 does, the value
  is that text, the one place this differs from Windows, and a note gives Windows' reading (ascii_text); where they only
  may be, the value is Windows' and the note gives the text (eight_bit);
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
from functools import cached_property
from unicodedata import category

from dissect.regf import regf

from . import registry
from .names import decode_utf16

BIG_SEGMENT = 16344                 # bytes of a big value in each of its segments
NUMBERS = {4: ("<I", 4), 5: (">I", 4), 11: ("<Q", 8)}       # REG_DWORD, REG_DWORD_BIG_ENDIAN, REG_QWORD
NO_CELL = (0, 0xFFFFFFFF)           # where a record names no cell
MAX_REASONS = 3                     # reasons given in one note
MAX_PROBLEMS = 100                  # notes kept of one key
MAX_UNREAD = 100_000                # records of one key that cannot be read before the rest of its list is left
KEY_CELL, VALUE_CELL = 80, 24       # the least bytes of a key's cell and of a value's: a hive has room for no more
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
        self.count, self.reasons = 0, []

    def add(self, exc: Exception) -> None:
        self.count += 1
        if len(self.reasons) < MAX_REASONS:
            self.reasons.append(_reason(exc))

    def text(self, what: str) -> str:
        return f"{self.count} of its {what} cannot be read ({'; '.join(self.reasons)})"


def _terminator(data: bytes) -> int:
    """Where the first UTF-16 NUL of `data` is, or the end of its whole characters."""
    at = data.find(b"\0\0")
    while at & 1 and at != -1:
        at = data.find(b"\0\0", at + 1)
    return at if at != -1 else len(data) // 2 * 2


PRINTABLE = re.compile(rb"[\t\n\r\x20-\x7e\x80-\xff]+")
ASCII_TEXT = re.compile(rb"[\x20-\x7e]+")
NOT_TEXT = {"Cc", "Cn", "Co"}       # Unicode categories no ordinary text has (but tabs and line ends): controls, unassigned
#                                     characters, private use
LEAST_ASCII = 8                     # bytes of ASCII that are 8-bit text where the value does not end as UTF-16 does
LEAST_ASCII_FITTING = 16            # and where it may: UTF-16 text can be all ASCII bytes by chance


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


def _closed(data: bytes) -> bool:
    """Whether a UTF-16 NUL is in `data`."""
    return _terminator(data) < len(data) // 2 * 2


def ascii_text(kind: int, data: bytes) -> str | list[str] | None:
    """The ASCII text a program stored in a string value, or None when the value is UTF-16 or may be. A list of strings
    is judged as a whole.

    It must never take real UTF-16 for ASCII: of 1,063,362 text values in 77 hives of Windows XP and 7 none was 8-bit
    (docs/research-log.md 89), and a quarter of the common Chinese characters are two printable ASCII bytes. So an even
    length with a UTF-16 NUL is UTF-16 whatever the bytes, and so is text with other bytes after it. Eight bytes are
    enough where the end does not fit UTF-16: a NUL but no UTF-16 one, or an odd length. Sixteen are needed where it
    may: an even length with no NUL (UTF-16 without its terminator), or a UTF-16 NUL and then one odd zero byte. Kana
    (U+30xx) do not count among the sixteen, as three of four hiragana are two ASCII bytes."""
    if len(data) < LEAST_ASCII or not data[1]:          # UTF-16 of a Latin letter has a NUL there
        return None
    closed = _closed(data)
    if closed and (kind == 7 or not len(data) % 2):
        return None
    if kind == 7 and data[-1] and b"\0" in data:        # a list cut before its end
        return None
    body = data.rstrip(b"\0")
    parts = body.split(b"\0") if kind == 7 else [body]
    if any(len(p) < 2 or not ASCII_TEXT.fullmatch(p) for p in parts):
        return None
    if closed or data[-1] and not len(data) % 2:
        enough = 2 * sum(high != 0x30 for high in body[1::2]) >= LEAST_ASCII_FITTING
    else:
        enough = sum(map(len, parts)) >= LEAST_ASCII
    if not enough:
        return None
    texts = [p.decode("ascii") for p in parts]
    return texts if kind == 7 else texts[0]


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


def eight_bit(kind: int, data: bytes, default: bool = False) -> str | None:
    """A note on a string whose bytes are 8-bit text where Windows keeps UTF-16 (ascii_text), with what a Windows
    program reads there; or on one whose bytes may be, with that text; or None. Two Chinese characters can be four ASCII
    letters too, so "may be" is only said for text ended by a single NUL, and for four or more ASCII characters with no
    NUL, or eight with several; and of a value that ends as UTF-16 does, only if its UTF-16 text holds what no text
    does. `default`: it is its key's default value (_rids)."""
    if kind not in (1, 2, 7) or len(data) < 3:
        return None
    if default and (numbers := _rids(kind, data)):
        return numbers
    if not data[1]:
        return None
    if not len(data) % 2 and _closed(data) and not any(
            category(c) in NOT_TEXT for c in set("".join(_utf16(kind, data)[0])) - set("\t\r\n")):
        return None
    if ascii_text(kind, data) is not None:
        read = _utf16(kind, data)[0]
        part = read[:200] if isinstance(read, str) else [t[:200] for t in read[:20]]
        return (f"stored as 8-bit text, not UTF-16: a Windows program reads {part!r}"
                + ("" if part == read else " (and more)"))
    if kind == 7:
        parts = data.rstrip(b"\0").split(b"\0")
        likely = all(len(p) > 1 and p.isascii() for p in parts) and len(data) - len(b"\0".join(parts)) < 3 \
            and (len(parts) > 1 or len(parts[0]) > 3)
    else:
        end = data.find(b"\0")
        parts = [data if end < 0 else data[:end]]
        single = end == len(data) - 1
        ascii_only = parts[0].isascii()
        likely = len(parts[0]) >= (2 if single else 4 if end < 0 else 8) and (
            ascii_only or single and 2 * sum(b < 0x80 for b in parts[0]) >= len(parts[0]))
    if not likely or not all(PRINTABLE.fullmatch(p) for p in parts):
        return None
    texts = [p[:200].decode("cp1252", "replace") for p in parts[:20]]
    return (f"its bytes may be 8-bit text, not UTF-16: {texts if kind == 7 else texts[0]!r}"
            + (" (and more)" if len(parts) > 20 or any(len(p) > 200 for p in parts) else "")
            + ("" if all(p.isascii() for p in parts) else " (read as Windows-1252)"))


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
        name = f"value {self.name[:255]!r}" if self.name else "the default value"
        text = f"key {self.key_name!r}: {name}" + (" " if text.startswith("cannot") else ": ") + text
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
            allocated, data = self.hive._cell_data(offset)
            step = {b"li": 4, b"lf": 8, b"lh": 8, **({b"ri": 4} if root else {})}.get(data[:2])
            if step is None:
                raise regf.Error(f"no subkey list at {offset:#x}")
        except Exception as exc:
            lost.append(f"a subkey list cannot be read ({_reason(exc)})")
            return
        if not allocated:
            lost.append("a list of its subkeys is in a cell marked free, so it may be another's")
        count = int.from_bytes(data[2:4], "little")
        room = (len(data) - 4) // step
        if count > room:
            lost.append(f"a subkey list of {count} has room for {room}")
        for i in range(min(count, room)):
            entry, = struct.unpack_from("<I", data, 4 + step * i)
            if data[:2] == b"ri":
                yield from self._entries(entry, lost, False)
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
        self.problems: dict = {}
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
        if text not in self.problems and len(self.problems) >= MAX_PROBLEMS:
            text = f"more of it is damaged than these {MAX_PROBLEMS} notes say"
        if text not in self.problems:
            self.problems[text] = None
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

    def values(self):
        count = self.cell.ValueList.Count
        if not count:
            if self.cell.ValueList.List not in NO_CELL:
                self.lost("its record counts no values, but names a list of them: damaged or altered, and values may be "
                          "missing here")
            return
        try:
            allocated, data = self.hive._cell_data(self.cell.ValueList.List)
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
                if i >= self.hive.length // VALUE_CELL or unread.count >= MAX_UNREAD:       # crafted, as in _Subkeys
                    self.lost(f"its list names {listed} values, more than the hive has room for or than can be read: "
                              f"those after the first {i} are not looked at")
                    break
                try:
                    allocated, record = self.hive._cell_data(offset, RECORD)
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
