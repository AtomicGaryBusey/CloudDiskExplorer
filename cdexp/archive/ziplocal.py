"""A zip's members from the local header in front of each one's data, for an archive whose own list (the central
directory at its end) is missing or damaged: a zip that is cut short, or whose end is overwritten.

A local header has a member's name, method, times, and as a rule its CRC-32 and sizes. It does not say whether the
member was since deleted or replaced, nor its attributes (so not that it is a symbolic link), its comment, or the
system it was made on. A member written to a pipe has zeros for its CRC-32 and sizes: a data descriptor behind its data
gives them, and where the data ends has to be found first: by decompressing it, or, for data that does not say where it
ends (stored, encrypted), by the first descriptor that gives the distance to it.

The archive is gone through once. The data of a member whose size is known is passed over unread, so the headers of a
zip stored in this one are not taken for members of this one.
"""

from __future__ import annotations

import re
import struct

from . import ArchiveError, Member, _visible
from .stream import PROGRESS_EVERY, _progress, bzip2, deflate, xz, zstd

LOCAL, CENTRAL, DESCRIPTOR = b"PK\x03\x04", b"PK\x01\x02", b"PK\x07\x08"
HEADERS = re.compile(rb"PK(?:\x03\x04|\x01\x02)")
SIGNATURES = re.compile(rb"PK(?:\x03\x04|\x01\x02|\x07\x08)")
ENDS_ITSELF = {8: deflate, 12: bzip2, 93: zstd, 95: xz}     # methods whose data says where it ends
# a descriptor's forms: its signature is optional, and its sizes are 64-bit ones in a Zip64 member
FORMS = ((4, "<III"), (4, "<IQQ"), (0, "<III"), (0, "<IQQ"))
FIRST_READ, MOST_READ = 64 << 10, 4 << 20
WORK_FREE = 64 << 20        # bytes looked through more than once in one archive, beside twice its size: crafted headers
                            # could each have all that follows them looked through for a data descriptor
RECORDS_TRIED = 4096        # signatures of the archive's own list looked at closer: each costs a read elsewhere
GAPS_KEPT = 10              # stretches of bytes that belong to no member, each in a problem of its own


class Window:
    """Reads that go forward through [0, end), a little at first and more while they go on without a jump, so that
    neither many small members nor a long search costs more than about one reading of what they cover."""

    def __init__(self, fh, end: int):
        self.fh, self.end = fh, end
        self.base, self.data, self.step = 0, b"", FIRST_READ // 2

    def get(self, at: int, n: int) -> bytes:
        n = min(n, self.end - at)
        if n <= 0:
            return b""
        if at < self.base or at + n > self.base + len(self.data):
            near = self.base <= at <= self.base + len(self.data)
            self.step = min(self.step * 2, MOST_READ) if near else FIRST_READ
            self.fh.seek(at)
            self.base, self.data = at, self.fh.read(min(max(self.step, 8 * n), self.end - at))
        return self.data[at - self.base:at - self.base + n]

    def peek(self, at: int, n: int) -> bytes:
        """A few bytes, without moving the window."""
        if self.base <= at and at + n <= self.base + len(self.data):
            return self.data[at - self.base:at - self.base + n]
        self.fh.seek(at)
        return self.fh.read(max(0, min(n, self.end - at)))

    def find(self, pattern, at: int, stop: int) -> int | None:
        while at + 4 <= stop:
            if len(self.get(at, 4)) < 4:
                return None
            hit = pattern.search(self.data, at - self.base, min(len(self.data), stop - self.base))
            if hit:
                return self.base + hit.start()
            at = max(at + 1, self.base + len(self.data) - 3)       # a signature may lie across two reads
        return None


class LocalHeaders:
    """The members of `fs` (a ZipFS) that have a local header in [start, end). `known`: the packed size of each member
    already listed, by the offset of its local header: passed over. `ref`: added to a header's offset for its
    member's ref."""

    def __init__(self, fs, start: int, end: int, size: int, known: dict[int, int] | None = None, ref: int = 0):
        self.fs, self.start, self.end, self.size = fs, start, end, size
        self.known, self.ref = known, ref
        self.window = Window(fs.fh, end)
        self.work = 2 * size + WORK_FREE
        self.directory: int | None = None       # where the archive's own list starts, when what is left of it is met
        self.gaps: list[tuple[int, int]] = []   # bytes that belong to no member
        self.records = RECORDS_TRIED
        self.unsure: str | None = None          # the member after which headers may be from inside its contents

    def members(self):
        at = expected = self.start
        while True:
            hit = self.window.find(HEADERS, at, self.end)
            if hit is None:
                break
            if self.window.get(hit, 4) == CENTRAL:
                if self._record(hit):
                    self.directory = hit
                    self._gap(expected, hit)
                    return
                at = hit + 4
                continue
            head = self._header(hit, strict=hit != expected)
            if head is None:
                at = hit + 4
                continue
            self._gap(expected, hit)
            if self.known is not None and hit in self.known:
                at = expected = max(hit + 30, head[-1] + self.known[hit])
                continue
            member, at = self._member(hit, *head)
            expected = at
            yield member
        self._gap(expected, self.end)

    def _record(self, at: int) -> bool:
        """Whether a record of the archive's own list is at `at`: it names a member whose local header is where it
        says (a zip stored in this one has a list too, whose offsets count from that one's start)."""
        if self.known is not None or self.records <= 0:
            return False
        self.records -= 1
        head = self.window.peek(at, 46)
        if len(head) < 46:
            return False
        return self.fs._names_a_member(self.window.peek(at, 46 + sum(struct.unpack_from("<HH", head, 28))), self.size)

    def _gap(self, start: int, end: int) -> None:
        if end > start:
            self.gaps.append((start, end))

    def _header(self, at: int, strict: bool = True):
        """The fields of the local header at `at`, or None when it is none: the signature alone can stand anywhere, so
        away from where one is due (`strict`) its version and method must be real ones."""
        from .zip import METHODS

        head = self.window.get(at, 30)
        if len(head) < 30:
            return None
        need, flags, method, time, date, crc, packed, size, length, extra = struct.unpack_from("<HHHHHIIIHH", head, 4)
        if need & 0xFF > 63 or not length or strict and method not in METHODS:
            return None
        rest = self.window.get(at + 30, length + extra)
        if len(rest) < length + extra:
            return None
        return flags, method, time, date, crc, packed, size, rest[:length], rest[length:], at + 30 + length + extra

    def _member(self, at: int, flags, method, time, date, crc, packed, size, raw, extra, start) -> tuple[Member, int]:
        """The member of one header, and the offset after its data."""
        from .zip import METHODS, _extras, _name, _unnamed

        fields = _extras(extra)
        stated = (crc, packed, size)
        if 1 in fields:         # Zip64: the size, then the packed size, where the header's own field is all ones
            z, pos = fields[1], 0
            if size == 0xFFFFFFFF and len(z) >= 8:
                size, pos = struct.unpack_from("<Q", z)[0], 8
            if packed == 0xFFFFFFFF and len(z) >= pos + 8:
                packed, = struct.unpack_from("<Q", z, pos)
        name, how = _name(raw, flags, fields.get(0x7075))
        # which system wrote it is not known here: backslashes are separators where no name on Unix would have them
        backslash = "\\" in name and "/" not in name and not {0x7875, 0x5855} & set(fields)
        m = Member(stored=name, kind="file", size=size, ref=self.ref + at, backslash=backslash)
        info = m.info
        if _unnamed(raw, flags, fields.get(0x7075)):
            info["_unnamed"] = raw, "cp437"
        info.update(method=METHODS.get(method, f"method {method}"), packed=packed, crc32=crc, offset=at,
                    note="listed from its local header" + (f"; {how}" if how else ""), _method=method, _disk=0,
                    _flags=flags, _raw_name=raw, _dostime=time, _central=stated, _local=True)
        self.fs._encryption(info, flags, method, fields)
        self.fs._times(m, fields, time, date)
        if self.unsure is not None:
            info["caution"] = (f"it may be from inside the contents of {_visible(self.unsure)!r}, whose end is not "
                               f"known")
        after = start + packed
        if flags & 8:           # its sizes are behind its data, whatever the header has
            after = self._described(m, start, size, method, flags)
        elif after > self.end:
            after = self._beyond(m, start, method, flags)
        if (name.endswith("/") or backslash and name.endswith("\\")) and not m.size:
            m.kind = "dir"
        return m, max(after, start)

    # -- where a member's data ends -------------------------------------------------------------------------------

    def _described(self, m: Member, start: int, size: int, method: int, flags: int) -> int:
        """A member whose CRC-32 and sizes a data descriptor gives: found, and put into `m`. Returns the offset after
        it."""
        info = m.info
        packed = info["packed"]
        found = self._descriptor(start + packed, packed, size)
        if found is None and packed and start + packed + 24 > self.end:
            # its header has them too (Info-ZIP's encrypted members): the descriptor, or the data too, is cut
            return start + packed if start + packed <= self.end else self._beyond(m, start, method, flags)
        if found is None:
            packed, found, why = self._look_for_end(m, start, method, flags)
        if found is not None:
            info["packed"] = packed
            crc, m.size, length = found
            if "_aes" not in info or info["_aes"][2] != 2:
                info["crc32"] = crc
            return start + packed + length
        info["packed"], info["crc32"] = packed, None
        if why:
            info["caution"] = "; ".join(filter(None, [info.get("caution"), why]))
        return start + packed

    def _beyond(self, m: Member, start: int, method: int, flags: int) -> int:
        """A member that runs past the end by its header's sizes: cut short there, or, if its data ends before, one
        with a wrong size in its header."""
        info, here = m.info, self.end - start
        if method in ENDS_ITSELF and not flags & 1:
            size, packed, state = self._decompress(start, method)
            if state == "whole":
                info["caution"] = f"its header gives {info['packed']} compressed bytes, but its data ends after {packed}"
                info["packed"], m.size = packed, size
                return start + packed
        self._cut(m, here)
        return self.end

    def _cut(self, m: Member, here: int, size: int | None = None) -> None:
        """`m` is cut short: `here` bytes of its data are there. `size`: what they decompress to, when the size of
        the whole is not known."""
        info = m.info
        what = "encrypted " if "encrypted" in info else "compressed " if info["_method"] else ""
        if self.end < self.size:        # the archive's own list follows: not the archive's end
            info["cut"] = "its data runs into the archive's own list, so the size in its header is wrong"
        elif size is None:
            info["cut"] = f"only {here} of its {info['packed']} {what}bytes are here: the archive ends inside it"
        else:
            there = f"{size} bytes" if size or not what else f"{here} {what}bytes"
            info["_unsized"] = True
            info["cut"] = f"the archive ends inside it: {there} of it are here, and the size of the whole is not known"
            m.size = size
        info["_here"] = here

    def _descriptor(self, at: int, packed: int, size: int | None, signed: bool | None = None):
        """(CRC-32, size, its own length) of the data descriptor at `at`, if one there gives `packed` bytes (and
        `size`, when known); else None."""
        data, fits = self.window.peek(at, 28), []
        for skip, form in FORMS:
            length = skip + struct.calcsize(form)
            if signed is not None and bool(skip) != signed or len(data) < length or \
                    skip and data[:4] != DESCRIPTOR:
                continue
            crc, there, whole = struct.unpack_from(form, data, skip)
            if there == packed and (size is None or whole == size):
                follows = data[length:length + 2]
                if packed > 64 and not whole:       # a 64-bit one the archive ends inside: this is the upper half of
                    continue                        # its packed size
                if follows == b"PK" or not follows and at + length >= self.end:
                    return crc, whole, length
                if skip and (packed or whole):      # one without its signature is taken only before another signature
                    fits.append((crc, whole, length))
        return fits[0] if fits else None

    def _look_for_end(self, m: Member, start: int, method: int, flags: int):
        """(packed size, the descriptor found there or None, what to say when there is none) of data whose size is
        only in its descriptor."""
        stored, damaged = method == 0 and not flags & 1, False
        if method in ENDS_ITSELF and not flags & 1 and self.work > 0:
            size, packed, state = self._decompress(start, method)
            self.work -= packed + size // 64
            if state == "cut":
                self._cut(m, packed, size)
                return packed, None, None
            if state == "whole":
                found = self._descriptor(start + packed, packed, size)
                if found is None:
                    m.size = size
                    return packed, None, "no data descriptor with its sizes follows its data: its CRC-32 is not known"
                return packed, found, None
            damaged = True
        first, at = None, start
        while True:
            hit = self.window.find(SIGNATURES, at, self.end)
            self.work -= (self.end if hit is None else hit) - at
            if hit is None:
                break
            what = self.window.get(hit, 4)
            if what == DESCRIPTOR:
                found = self._descriptor(hit, hit - start, hit - start if stored else None, signed=True)
                if found:
                    return hit - start, found, None
            elif self._header(hit) if what == LOCAL else self._record(hit):
                for back in (12, 20):       # one without its signature, right before the next header
                    if hit - back >= start:
                        packed = hit - back - start
                        found = self._descriptor(hit - back, packed, packed if stored else None, signed=False)
                        if found and found[2] == back:
                            return packed, found, None
                if first is None:
                    first = hit
            at = hit + 4
            if first is not None and self.work <= 0:
                break
        # A stored member that starts with a local header holds a zip: what headers follow are that one's.
        if first is None or stored and first == start and self.work > 0:
            here = self._without_descriptor(start) - start
            self._cut(m, here, here if stored else 0)
            if damaged:
                m.info["cut"] = "its compressed data is damaged, and where it ends is not known"
            return self.end - start, None, None
        self.unsure = m.stored
        packed = first - start
        if stored:
            m.size = packed
        else:
            m.size, m.info["cut"], m.info["_here"], m.info["_unsized"] = 0, "its size is not known", packed, True
        return packed, None, ("its compressed data is damaged, and " if damaged else "") + \
            ("no data descriptor says where its data ends: taken to end at the next local header, which may be one "
             "inside its contents")

    def _without_descriptor(self, start: int) -> int:
        """The end of what is there of a member's data that starts at `start`: before the data descriptor when the
        archive ends inside that."""
        at = max(start, self.end - 23)
        tail = self.window.peek(at, 23)
        for hit in (m.start() for m in re.finditer(re.escape(DESCRIPTOR), tail)):
            stated = tail[hit + 8:hit + 16]         # the packed size, or as much of it as is there
            if (at + hit - start).to_bytes(8, "little").startswith(stated[:4]):
                return at + hit
        return self.end

    def _decompress(self, start: int, method: int) -> tuple[int, int, str]:
        """(decompressed size, compressed bytes, "whole", "cut" or "damaged") of the data at `start`."""
        dec, at, size, step = ENDS_ITSELF[method](), start, 0, 4 << 10
        callback, reported = getattr(_progress, "callback", None), 0
        while not dec.eof:
            piece, asked = b"", dec.needs_input
            if asked:
                piece = self.window.get(at, step)
                at, step = at + len(piece), min(step * 2, 256 << 10)
            try:
                out = dec.decompress(piece, 1 << 20)
            except ArchiveError:
                return size, at - start, "damaged"
            size += len(out)
            if asked and not piece and not out:
                return size, at - start, "cut"
            if callback is not None and size - reported >= PROGRESS_EVERY:
                reported = size
                callback(size)
        return size, at - len(dec.unused_data) - start, "whole"
