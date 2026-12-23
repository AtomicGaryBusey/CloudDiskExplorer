"""systemd's journal files (/var/log/journal/MACHINE/*.journal, *.journal~; /run/log/journal), read from their bytes.

Written from systemd's "Journal File Format" (https://systemd.io/JOURNAL_FILE_FORMAT/); no code is taken from systemd.
A header, then objects, each on an 8-byte boundary with its type, flags and size in front: a DATA object holds one
FIELD=value, once however many entries have it; an ENTRY its sequence number, times, boot and the offsets of its
data; ENTRY_ARRAY objects, chained from the header, list the entries in the order they were written.

- Older files (Jenkins hashes) and keyed-hash ones read alike, as nothing here looks a value up by its hash. The
  regular layout and the compact one (systemd 252: 32-bit offsets) are both read, and values compressed with zstd, xz
  or LZ4.
- The entries are read from the arrays, then every object is walked in file order: an ENTRY no array lists (journald
  stopped before it linked it, or the array is damaged) is given with `listed` False.
- Not checked: the values' hashes (`journalctl --verify` does), and the seals of a sealed journal (TAG objects).

Every offset, size and count is the evidence's: arrays and their entries must go forward through the file (as
journald, which only appends, writes them), so no loop is followed and no entry given twice; an entry's fields, a value's
length and the bytes one file may make are bounded. JournalFile raises JournalError for a file that cannot be read at
all; anything less goes to its `notes` or to the entry's own `problems`."""

from __future__ import annotations

import lzma
import struct
from collections import OrderedDict

from . import zstdframe
from .erofs import ErofsError, lz4_block

SIGNATURE = b"LPKSHHRH"
DATA, ENTRY, ENTRY_ARRAY = 1, 3, 6
XZ, LZ4, KEYED, ZSTD, COMPACT = 1, 2, 4, 8, 16           # the header's incompatible flags
OBJECT_XZ, OBJECT_LZ4, OBJECT_ZSTD = 1, 2, 4             # a DATA object's own
STATES = {0: "offline", 1: "online", 2: "archived"}
FLAGS = {XZ: "xz", LZ4: "lz4", KEYED: "keyed-hash", ZSTD: "zstd", COMPACT: "compact"}

MAX_FILE = 8 << 30              # journald's own limit is 4 GiB for a compact file, and 128 MiB as it is set up
MAX_VALUE = 1 << 20             # bytes of one field's value read; the rest is said to be left out
MAX_FIELDS = 4096               # fields read of one entry (journald writes at most 1,024)
MAX_ENTRY = 16 << 20            # bytes of values read for one entry
MAX_ENTRY_PROBLEMS = 5          # fields not read that one entry names; the others are counted
CACHE_VALUES = 32 << 20         # bytes of values kept, as entries share them (a host name, a unit)
CACHED_VALUE = 64 << 10         # the longest value kept
BLOCK = 64 << 10                # read at a time
BLOCKS = 1024                   # and kept
MAX_NAME = 64                   # characters of a field's name, journald's own limit

_OBJECT = struct.Struct("<BB6xQ")
_ENTRY = struct.Struct("<QQQ16s")
_U64 = struct.Struct("<Q")


class JournalError(ValueError):
    """Not a journal file, or one this reader cannot read at all."""


class Entry:
    """One entry: where it is, its own numbers, and its data objects' places (JournalFile.fields reads them)."""

    __slots__ = ("offset", "size", "sequence", "realtime", "monotonic", "boot_id", "listed", "problems")

    def __init__(self, offset, size, sequence, realtime, monotonic, boot_id, listed):
        self.offset, self.size, self.sequence = offset, size, sequence
        self.realtime, self.monotonic = realtime, monotonic         # microseconds
        self.boot_id, self.listed = boot_id, listed
        self.problems: list[str] = []


class JournalFile:
    """A journal file over a seekable handle of `size` bytes."""

    def __init__(self, fh, size: int):
        self.fh, self.size = fh, size
        self.notes: list[str] = []
        self._blocks: OrderedDict[int, bytes] = OrderedDict()
        self._values: dict[int, tuple] = {}
        self._kept = 0
        self.budget = (1 << 30) + 32 * size     # bytes of values made from this file, in all
        if size > MAX_FILE:
            raise JournalError(f"{size} bytes, larger than {MAX_FILE}")
        head = self.read(0, 208)
        if head[:8] != SIGNATURE:
            raise JournalError("not a systemd journal file (no LPKSHHRH signature)")
        if len(head) < 208:
            raise JournalError(f"cut short in its header, at {len(head)} bytes")
        self.compatible, self.incompatible, state = struct.unpack_from("<IIB", head, 8)
        self.state = STATES.get(state, f"unknown ({state})")
        self.file_id, self.machine_id, self.tail_boot_id, self.sequence_id = (
            head[at:at + 16].hex() for at in (24, 40, 56, 72))
        self.header_size, self.arena_size = struct.unpack_from("<QQ", head, 88)
        self.tail_object, self.n_objects, self.n_entries = struct.unpack_from("<QQQ", head, 136)
        self.array_offset, = struct.unpack_from("<Q", head, 176)
        unknown = self.incompatible & ~sum(FLAGS)
        if unknown:
            raise JournalError(f"incompatible flag(s) {unknown:#x}, a format newer than this reader")
        if not 208 <= self.header_size <= size or self.header_size % 8:
            raise JournalError(f"a header of {self.header_size} bytes, in a file of {size}")
        self.compact = bool(self.incompatible & COMPACT)
        self.reached = bytearray((size >> 6) + 1)       # a bit for each 8-byte place an entry was given from
        if self.header_size + self.arena_size > size:
            self.notes.append(f"cut short: its header gives {self.header_size + self.arena_size} bytes and the file "
                              f"has {size}")

    @property
    def flags(self) -> list[str]:
        return [name for bit, name in FLAGS.items() if self.incompatible & bit] + (
            ["sealed"] if self.compatible & 1 else [])

    def read(self, offset: int, length: int) -> bytes:
        """Up to `length` bytes at `offset`; fewer at the file's end."""
        end = min(offset + length, self.size)
        if offset >= end:
            return b""
        first, last = offset // BLOCK, (end - 1) // BLOCK
        if first == last:
            at = first * BLOCK
            return self._block(first)[offset - at:end - at]
        parts = [self._block(n) for n in range(first, last + 1)]
        if any(len(p) < BLOCK for p in parts[:-1]):
            raise ValueError("its bytes could not all be read")
        return b"".join(parts)[offset - first * BLOCK:end - first * BLOCK]

    def _block(self, n: int) -> bytes:
        block = self._blocks.get(n)
        if block is not None:
            self._blocks.move_to_end(n)
            return block
        want = min(BLOCK, self.size - n * BLOCK)
        self.fh.seek(n * BLOCK)
        parts = []
        while want > 0:
            got = self.fh.read(want)
            if not got:
                break
            parts.append(got)
            want -= len(got)
        block = self._blocks[n] = b"".join(parts)
        if len(self._blocks) > BLOCKS:
            self._blocks.popitem(last=False)
        return block

    def _object(self, offset: int, smallest: int = 16) -> tuple[int, int, int]:
        """(type, flags, size) of the object at `offset`; ValueError where none can be."""
        if offset % 8 or not self.header_size <= offset <= self.size - 16:
            raise ValueError("outside the file, or not on an 8-byte boundary")
        head = self.read(offset, 16)
        if len(head) < 16:
            raise ValueError("cut short")
        kind, flags, size = _OBJECT.unpack(head)
        if size < smallest or size > self.size - offset:
            raise ValueError(f"an object of {size} bytes (type {kind})")
        return kind, flags, size

    def _entry(self, offset: int, listed: bool) -> Entry:
        kind, _, size = self._object(offset)
        if kind != ENTRY or size < 64:
            raise ValueError(f"an object of type {kind}, {size} bytes: no entry")
        head = self.read(offset + 16, 40)
        if len(head) < 40:
            raise ValueError("cut short")
        sequence, realtime, monotonic, boot = _ENTRY.unpack(head)
        return Entry(offset, size, sequence, realtime, monotonic, boot.hex(), listed)

    def entries(self):
        """Every entry: those the arrays list, in that order, then the ones only the walk over the objects finds."""
        yield from self._listed()
        yield from self._unlisted()

    def _listed(self):
        step = 4 if self.compact else 8
        at, end, given = self.array_offset, 0, 0
        bad, first_bad = 0, None
        while at:
            try:
                kind, _, size = self._object(at, 24)
                if kind != ENTRY_ARRAY:
                    raise ValueError(f"an object of type {kind}: no entry array")
                following, = _U64.unpack(self.read(at + 16, 8).ljust(8, b"\0"))
                place, stop = at + 24, at + size
                while place + step <= stop:
                    raw = self.read(place, min(4096, stop - place))
                    raw = raw[:len(raw) // step * step]
                    if not raw:
                        raise ValueError("cut short")
                    place += len(raw)
                    for offset in struct.unpack(f"<{len(raw) // step}{'I' if step == 4 else 'Q'}", raw):
                        if not offset:              # room not used yet
                            place = stop
                            break
                        try:
                            if offset < end:
                                raise ValueError("before the end of the entry listed ahead of it")
                            entry = self._entry(offset, True)
                        except ValueError as exc:
                            bad += 1
                            first_bad = first_bad or f"{offset:#x}: {exc}"
                            continue
                        end = offset + entry.size
                        self.reached[offset >> 6] |= 1 << (offset >> 3 & 7)
                        given += 1
                        yield entry
                if following and following <= at:
                    raise ValueError(f"the array after it is not further on ({following:#x})")
            except ValueError as exc:
                self.notes.append(f"the list of entries stops at {at:#x}: {exc}")
                break
            at = following
        if bad:
            self.notes.append(f"{bad} place(s) in the list of entries lead to no entry (the first, {first_bad})")
        if given != self.n_entries:
            self.notes.append(f"its header counts {self.n_entries} entries, its list leads to {given}")

    def _unlisted(self):
        at, found = self.header_size, 0
        last = min(self.size, self.header_size + self.arena_size)
        while at + 16 <= last:
            try:
                kind, _, size = self._object(at)
                if kind == ENTRY and size >= 64 and not self.reached[at >> 6] & 1 << (at >> 3 & 7):
                    entry = self._entry(at, False)
                    found += 1
                    yield entry
            except ValueError as exc:
                # zeros past the last object are room set aside; anything else, or earlier, is damage
                if at <= self.tail_object or any(self.read(at, 16)):
                    self.notes.append(f"the walk over its objects stops at {at:#x} of {self.size:#x}: {exc}; an entry "
                                      f"past there that no list leads to is not found")
                break
            at += size + 7 & ~7
        if found:
            self.notes.append(f"{found} entr(ies) that no list leads to, found by walking its objects")

    def fields(self, entry: Entry) -> list[tuple[str, bytes]]:
        """An entry's (field name, value) pairs in its own order; what could not be read is said in its `problems`."""
        step = 4 if self.compact else 16
        count = (entry.size - 64) // step
        out, bad, made = [], 0, 0

        def problem(text):
            nonlocal bad
            bad += 1
            if bad <= MAX_ENTRY_PROBLEMS:
                entry.problems.append(text)

        if count > MAX_FIELDS:
            problem(f"{count} fields: the first {MAX_FIELDS} read")
            count = MAX_FIELDS
        try:
            raw = self.read(entry.offset + 64, count * step)
        except ValueError:
            raw = b""
        if len(raw) < count * step:
            problem("cut short in its list of fields")
            raw = raw[:len(raw) // step * step]
        items = struct.unpack(f"<{len(raw) // 4}I", raw) if step == 4 else struct.unpack(f"<{len(raw) // 8}Q", raw)
        for n in range(0, len(items), 1 if step == 4 else 2):
            offset = items[n]
            if made > MAX_ENTRY:
                problem(f"more than {MAX_ENTRY} bytes of values: the rest of its fields are not read")
                break
            got = self._values.get(offset)
            if got is None:
                try:
                    got = self._value(offset)
                except ValueError as exc:
                    problem(f"a field not read (at {offset:#x}: {exc})")
                    continue
            name, value, stored_hash, note = got
            if step == 16 and stored_hash != items[n + 1]:
                problem(f"a field not read (at {offset:#x}: another value's hash than the entry's)")
                continue
            made += len(value)
            if note:
                problem(f"{name}: {note}")
            out.append((name, value))
        if bad > MAX_ENTRY_PROBLEMS:
            entry.problems.append(f"and {bad - MAX_ENTRY_PROBLEMS} more")
        return out

    def _value(self, offset: int) -> tuple[str, bytes, int, str | None]:
        """(field name, value, the hash stored with it, a note where the value is not whole) of a DATA object."""
        start = 72 if self.compact else 64
        kind, flags, size = self._object(offset, start)
        if kind != DATA:
            raise ValueError(f"an object of type {kind}: no field")
        if self.budget <= 0:
            raise ValueError("the values read from this file reached this reader's bound")
        stored_hash, = _U64.unpack(self.read(offset + 16, 8).ljust(8, b"\0"))
        length = size - start
        most = MAX_VALUE + MAX_NAME + 1
        packed = flags & 7
        data = self.read(offset + start, min(length, most + (1 << 16 if packed else 0)))
        self.budget -= len(data)
        if packed:
            data = self._unpacked(packed, data, most + 1)
            self.budget -= len(data)
            whole = len(data) <= most
        else:
            whole = len(data) == length
        name, sign, _ = data[:MAX_NAME + 1].partition(b"=")
        if not sign or not name:
            raise ValueError("no field name in it")
        value = data[len(name) + 1:]
        note = None
        if not whole or len(value) > MAX_VALUE:
            value = value[:MAX_VALUE]
            note = f"only the first {len(value)} bytes read" + ("" if packed else f" of {length - len(name) - 1}")
        got = (name.decode("ascii", "backslashreplace"), value, stored_hash, note)
        if len(value) <= CACHED_VALUE:
            if self._kept > CACHE_VALUES:
                self._values.clear()
                self._kept = 0
            self._values[offset] = got
            self._kept += len(value) + 200
        return got

    @staticmethod
    def _unpacked(packed: int, data: bytes, limit: int) -> bytes:
        """A compressed payload decompressed, to at most `limit` bytes; ValueError where it does not decode."""
        if packed == OBJECT_ZSTD:
            try:
                return zstdframe.decompress(data, limit)
            except zstdframe.ZstdUnavailable as exc:
                raise ValueError(str(exc)) from None
            except ValueError as exc:
                raise ValueError(f"its zstd data does not decompress: {exc}") from None
        if packed == OBJECT_XZ:
            engine = lzma.LZMADecompressor(lzma.FORMAT_XZ, memlimit=128 << 20)
            try:
                out = engine.decompress(data, max_length=limit)
            except lzma.LZMAError as exc:
                raise ValueError(f"its xz data does not decompress: {exc}") from None
            if len(out) < limit and not engine.eof:
                raise ValueError("its xz data is cut short")
            return out
        if packed == OBJECT_LZ4:
            size, = _U64.unpack(data[:8].ljust(8, b"\0"))       # the length unpacked, then one LZ4 block
            try:
                out = lz4_block(data[8:], min(size, limit))
            except ErofsError as exc:
                raise ValueError(f"its LZ4 data does not decompress: {exc}") from None
            if len(out) != min(size, limit):
                raise ValueError(f"its LZ4 data gave {len(out)} bytes of {size}")
            return out
        raise ValueError(f"compressed in an unknown way (flags {packed:#x})")
