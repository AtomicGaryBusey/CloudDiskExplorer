"""Windows Imaging Format files (.wim, .swm), our own reader: Windows' setup media, recovery environments (winre.wim) and
images that DISM or ImageX captured.

A WIM is a header, a table of its data (each piece once, by its SHA-1) and per image a "metadata resource": the security
descriptors and the tree of directory entries, with each file's times, attributes and the SHA-1 of each of its streams.
Data is stored, or compressed by chunks as in a WOF file (wof.py): XPRESS or LZX, each chunk by itself, so a read in the
middle of a file costs its chunks only. In a solid one (an .esd file), files lie one after the other in a block that is
compressed with LZMS (lzms.py) in chunks of up to 64 MiB: a read costs what lies before it in its chunk.

A split set (X.swm, X2.swm, ...) is read as one when its parts are given end to end (parts.py finds them): each part has
a header and a table of the data in it, and the first has the images' lists of files.

One image is the root. Of several, image N is the directory N. A named stream is listed beside its file as NAME:STREAM.
Data that no image refers to (left behind when an image was deleted or a file changed) is listed too, under
UNREFERENCED, by its SHA-1: nothing in the file says its name.

Layout as wimlib documents it (wimlib/header.h, blob_table.c, dentry.c) and as DISM writes it, checked on its files.
"""

from __future__ import annotations

import hashlib
import io
import re
import struct
import threading
from bisect import bisect_right
from dataclasses import dataclass, replace
from itertools import accumulate

from . import ArchiveError, ArchiveFS, Member, filetime
from .. import lzms, seeking
from ..unread import unanswered
from ..wof import WofError, WofStream, _decompressor

MAGIC = b"MSWIM\0\0\0"
HEADER = 208
FLAG_XPRESS, FLAG_LZX, FLAG_LZMS, FLAG_XPRESS2 = 0x20000, 0x40000, 0x80000, 0x200000
COMPRESSIONS = FLAG_XPRESS | FLAG_LZX | FLAG_LZMS | FLAG_XPRESS2
IS_METADATA, IS_COMPRESSED, IS_SPANNED, IS_SOLID = 2, 4, 8, 16
ENTRY = 50                      # of the table of data
DENTRY = 102                    # a directory entry's fixed part
STREAM = 38                     # an extra stream entry's fixed part
MAX_TABLE = 64 << 20            # bytes of the table of data that are read (1.3 million pieces)
MAX_METADATA = 512 << 20        # bytes of one image's metadata, unpacked
MAX_METADATA_ALL = 2 << 30      # and of all the images'
MAX_FAILED = 1 << 30            # and of those that cannot be unpacked, so that they do not take what the others need
MAX_PATHS = 256 << 20           # characters in all the paths listed: folders in each other make long ones of a few bytes
MEMBER = 100                    # counted with each path, for what else is kept of it
MAX_SAID = 20                   # damaged places of a list of files that are each told
MAX_XML = 16 << 20
SOLID = 1 << 32                 # the "size" of a table entry that is a solid block itself
MAX_CHUNKS = 1 << 20            # of all the solid blocks
MAX_BLOCKS = 1 << 16
SET_UP = 1 << 14                # what beginning a chunk costs, as bytes decompressed
MAX_LINKS = 64 << 20            # bytes of solid blocks decompressed, at most, to see where links lead
KEPT_CHUNKS = 3                 # of solid blocks, decompressed: up to 64 MiB each, twice that while one is read
CHUNKS = {"LZX": 32768, "XPRESS": 65536, "LZMS": lzms.MAX_CHUNK}    # the largest that are decompressed
MAX_REPARSE = 16 << 10          # a reparse point's data, by NTFS' own limit
MAX_SECURITY = 64 << 20         # bytes of all the images' security descriptors that are kept
REPARSE, DIRECTORY, ENCRYPTED = 0x400, 0x10, 0x4000
SYMLINK, JUNCTION = 0xA000000C, 0xA0000003
NONE = bytes(20)
LISTS = "[lists of files]"
UNREFERENCED = "[data of no image]"
LEFT_REF = 1 << 60              # the refs of UNREFERENCED: this plus the place in the table


@dataclass(frozen=True)
class Resource:
    """Where a piece of data is: `packed` bytes at `offset`, `size` when unpacked."""
    offset: int
    packed: int
    size: int
    flags: int
    part: int = 1               # of a set, as the table says
    held: int = 1               # the part whose table it is
    end: int | None = None      # where that part ends; None: where the file does
    run: int | None = None      # of data in solid blocks: which of the table's rows of them, and `offset` is in what they hold

    @classmethod
    def at(cls, raw: bytes, at: int, part: int = 1, of: "Part | None" = None) -> "Resource":
        packed, offset, size = struct.unpack_from("<QQQ", raw, at)
        base, held, end = (of.base, of.number, of.end) if of else (0, part, None)
        return cls(base + offset, packed & (1 << 56) - 1, size, packed >> 56, part, held, end)


@dataclass(frozen=True)
class Part:
    """One file of a set: its number, and where it lies in what is read."""
    number: int
    base: int
    end: int
    head: bytes


class _Far(ArchiveError):
    """What says where a link leads costs too much to read."""


class _TooMuch(ArchiveError):
    """More than is listed: the rest of it is not."""


class _Over(ArchiveError):
    """An image's lists of files take more bytes than there are."""


class _Block:
    """A solid block: its chunks' places, and how to read them."""

    def __init__(self, fs: "WimFS", at: Resource, left: int):
        self.fs, self.at = fs, at
        if at.packed < 16 or at.offset + at.packed > fs._end_of(at):
            raise ArchiveError("a solid block goes on past the end of the file")
        fs.fh.seek(at.offset)
        head = fs.fh.read(16)
        if len(head) < 16:
            raise ArchiveError("a solid block that cannot be read")
        self.size, self.chunk, kind = struct.unpack("<QII", head)
        self.method = {0: None, 1: "XPRESS", 2: "LZX", 3: "LZMS"}.get(kind, f"unknown ({kind})")
        if self.method is not None and not (4096 <= self.chunk <= CHUNKS.get(self.method, 0)) or self.chunk & self.chunk - 1 or not self.chunk:
            raise ArchiveError(f"a solid block with {self.method or 'no'} compression in chunks of {self.chunk} bytes is not decompressed")
        count = -(-self.size // self.chunk)
        if 16 + 4 * count > at.packed:
            raise ArchiveError(f"a solid block that says it holds {self.size} bytes, in {at.packed}")
        if count > left:                # `left`: what the others leave of MAX_CHUNKS
            raise ArchiveError(f"its solid blocks have more than {MAX_CHUNKS} chunks")
        self.count, self.places = count, []

    def load(self) -> None:
        self.fs.fh.seek(self.at.offset + 16)
        raw = self.fs.fh.read(4 * self.count)
        if len(raw) < 4 * self.count:
            raise ArchiveError("a solid block whose table of chunks cannot be read")
        self.places = [0, *accumulate(struct.unpack(f"<{self.count}I", raw))]

    def read(self, offset: int, size: int, spend=None) -> bytes:
        """Some bytes from `offset` on: as far as its chunk goes, at most. `spend` is told, before the work, how many bytes
        are read and decompressed for it, and raises when that is too many."""
        spend = spend or (lambda n: None)
        index, inside = divmod(offset, self.chunk)
        whole = min(self.chunk, self.size - index * self.chunk)
        end = min(inside + size, whole)
        kept, key = self.fs._kept, (self.at.offset, index)
        start, stop = self.places[index], self.places[index + 1]
        first = self.at.offset + 16 + 4 * (len(self.places) - 1)
        decoder = kept.pop(key, None)
        if decoder is None:
            if first + stop > self.at.offset + self.at.packed or not 0 < stop - start <= whole:
                raise ArchiveError(f"chunk {index} of a solid block has a size that cannot be ({stop - start} bytes)")
            if stop - start == whole:           # stored: only what is asked for is read, and nothing is kept
                spend(end - inside)
                return self._bytes(first + start + inside, end - inside, index)
            if self.method is None:
                raise ArchiveError(f"chunk {index} of a solid block is damaged: stored, and its size is not that of what it holds")
            spend(SET_UP + stop - start + (0 if self.method == "LZMS" else whole))
            decoder = self._decoder(self._bytes(first + start, stop - start, index), whole, index)
        while len(kept) >= KEPT_CHUNKS:
            del kept[next(iter(kept))]
        kept[key] = decoder
        if isinstance(decoder, bytes):
            spend(end - inside)
            return decoder[inside:end]
        known, made = max(end - inside, end - len(decoder.out)), decoder.made
        spend(known)
        try:
            data = bytes(decoder.upto(end)[inside:end])
        except ValueError as exc:
            data, damage = b"", exc
        else:
            damage = None
        spend(max(0, decoder.made - made - known))      # a step goes on past what was asked for
        if damage is not None:
            raise ArchiveError(f"chunk {index} of a solid block is damaged: {damage}")
        return data

    def _bytes(self, at: int, size: int, index: int) -> bytes:
        self.fs.fh.seek(at)
        data = self.fs.fh.read(size)
        if len(data) < size:
            raise ArchiveError(f"chunk {index} of a solid block cannot be read whole")
        return data

    def _decoder(self, data: bytes, whole: int, index: int):
        try:
            if self.method == "LZMS":
                return lzms.Decoder(data, whole)
            made = _decompressor(self.method.lower())(data, whole)
        except (ValueError, IndexError, struct.error) as exc:
            raise ArchiveError(f"chunk {index} of a solid block is damaged: {exc}") from None
        if len(made) != whole:
            raise ArchiveError(f"chunk {index} of a solid block is damaged: it gives {len(made)} of {whole} bytes")
        return bytes(made)


class _InBlocks(io.RawIOBase):
    """Data in a row of solid blocks, which count as one."""

    def __init__(self, fs: "WimFS", blob: Resource):
        self.fs, self.at, self.size, self.pos, self.spend = fs, blob.offset, blob.size, 0, None
        with fs._reading:
            self.blocks, self.starts, total = fs._blocks(blob.run)
        if blob.offset + blob.size > total:
            raise ArchiveError(f"its data is said to lie past the end of the solid block ({total} bytes)")

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        self.pos = seeking.position(self.pos, self.size, offset, whence)
        return self.pos

    def readinto(self, buffer):
        want = min(len(buffer), max(0, self.size - self.pos))
        if not want:
            return 0
        at = self.at + self.pos
        n = bisect_right(self.starts, at) - 1
        block = self.blocks[n]
        with self.fs._reading:          # a chunk's decoder goes on from where the last read left it
            data = block.read(at - self.starts[n], want, self.spend)
        buffer[:len(data)] = data
        self.pos += len(data)
        return len(data)

    def read(self, n=-1):
        n = max(0, self.size - self.pos) if n is None or n < 0 else n
        out = bytearray()
        while len(out) < n and (piece := super().read(n - len(out))):
            out += piece
        return bytes(out)


class _Chunks(WofStream):
    """A compressed piece of data. Damage is an ArchiveError, as of any archive."""

    def __init__(self, *args):
        try:
            super().__init__(*args)
        except WofError as exc:
            raise ArchiveError(str(exc).replace("WofCompressedData", "its data")) from None

    def _chunk(self, index: int) -> bytes:
        try:
            return super()._chunk(index)
        except WofError as exc:
            raise ArchiveError(str(exc).replace("WofCompressedData", "its data")) from None


class WimFS(ArchiveFS):
    kind = "wim"

    def __init__(self, fh):
        super().__init__(fh)
        fh.seek(0, io.SEEK_END)
        self.end = fh.tell()
        fh.seek(0)
        head = fh.read(HEADER)
        if len(head) < HEADER or not head.startswith(MAGIC):
            raise ArchiveError("not a WIM file, or one cut short in its header")
        self.version, self.flags, self.chunk = struct.unpack_from("<III", head, 12)
        self.guid = head[24:40]
        self.part, self.parts, self.image_count = struct.unpack_from("<HHI", head, 40)
        self.method = next((name for flag, name in ((FLAG_LZX, "LZX"), (FLAG_XPRESS, "XPRESS"), (FLAG_LZMS, "LZMS"),
                                                    (FLAG_XPRESS2, "XPRESS")) if self.flags & flag), None)
        self.here = self._parts_here(head)
        first = next((p for p in self.here if p.number == 1), self.here[0])
        self.part, self.image_count = first.number, struct.unpack_from("<I", first.head, 44)[0]
        self.table, self.xml = Resource.at(first.head, 48, of=first), Resource.at(first.head, 72, of=first)
        self._table_left = MAX_TABLE
        self.blobs: dict[bytes, Resource] = {}
        self.images: list[Resource] = []
        self._order: list[tuple[bytes, Resource]] = []      # every piece of this file, those of one SHA-1 too
        self._lists: list[tuple[bytes, Resource]] = []
        self._runs: list[list[Resource]] = []           # of solid blocks, each a row in one part's table
        self._opened: dict[int, tuple | str] = {}
        self._kept: dict[tuple[int, int], object] = {}
        self._chunks_left = MAX_CHUNKS
        self._reading = threading.Lock()
        for one in self.here:
            if self._table_left:
                self._read_table(one)
        self.names = self._image_names()

    def _blocks(self, run: int) -> tuple[list[_Block], list[int], int]:
        """The blocks of a row, where each starts in what they hold together, and how much that is."""
        if run not in self._opened:
            blocks, left = [], self._chunks_left
            try:
                if len(self._runs[run]) > MAX_BLOCKS:
                    raise ArchiveError(f"{len(self._runs[run])} solid blocks")
                for at in self._runs[run]:          # all their heads first: a row that cannot be costs no more than those
                    blocks.append(_Block(self, at, left))
                    left -= blocks[-1].count
                self._chunks_left = left
                for block in blocks:
                    block.load()
            except ArchiveError as exc:
                if unanswered(exc) is not None:
                    raise
                self._opened[run] = str(exc)        # said again, not tried again; it takes nothing from the others
            else:
                starts = [0, *accumulate(block.size for block in blocks)]
                self._opened[run] = blocks, starts[:-1], starts[-1]
        if isinstance(self._opened[run], str):
            raise ArchiveError(self._opened[run])
        return self._opened[run]

    def _parts_here(self, head: bytes) -> list[Part]:
        """The parts of the set that are here, by where they lie; one, for a file by itself. A part is of the set when its
        header has the set's GUID, compression and number of parts, and no part before it has its number."""
        from ..parts import boundaries_of

        alone, bounds = [Part(self.part, 0, self.end, head)], boundaries_of(self.fh) or []
        if self.parts < 2 or len(bounds) < 2:
            return alone
        out, numbers, other = alone, {self.part}, []
        for n, (base, size) in enumerate(bounds[1:], 2):
            self.fh.seek(base)
            one = self.fh.read(HEADER)
            if len(one) < HEADER or not one.startswith(MAGIC):
                if n == 2:              # one file, cut in pieces anywhere: read as it is
                    return alone
                other.append(n)
                continue
            number, = struct.unpack_from("<H", one, 40)
            how = struct.unpack_from("<I", one, 16)[0] ^ self.flags
            if how & COMPRESSIONS or one[20:40] != head[20:40] or one[42:44] != head[42:44] or not 1 <= number <= self.parts or number in numbers:
                other.append(n)
                continue
            if len(out) == 1:
                out = [Part(self.part, 0, bounds[0][1], head)]
            numbers.add(number)
            out.append(Part(number, base, base + size, one))
        if other:
            self.problems.append(f"{len(other)} of the {len(bounds)} files given {'is' if len(other) == 1 else 'are'} no part of this "
                                 f"set, or one that is there already, and not read: number {', '.join(map(str, other[:MAX_SAID]))}"
                                 + (" and more" if other[MAX_SAID:] else ""))
        return out if len(out) > 1 else [Part(self.part, 0, bounds[0][1], head)]

    def _which(self) -> str:
        """Which parts of a set are read."""
        if len(self.here) == 1:
            return f"part {self.part} of a set of {self.parts}"
        numbers = sorted(p.number for p in self.here)
        if len(numbers) == self.parts:
            return f"a set of {self.parts} parts"
        return (f"parts {', '.join(map(str, numbers[:MAX_SAID]))}{' and more' if numbers[MAX_SAID:] else ''} of a set of "
                f"{self.parts}")

    def _read_table(self, one: Part) -> None:
        table, of = Resource.at(one.head, 48, one.number, one), f" of part {one.number}" if len(self.here) > 1 else ""
        size = table.size
        if cut := size > self._table_left:
            self.problems.append(f"the table of data{of} is {size} bytes, of which {self._table_left} are read")
            size = self._table_left
        try:
            raw = self._stream(table).read(size)
        except ArchiveError as exc:
            if of:                      # the other parts are read all the same
                self.problems.append(f"the table of data{of} cannot be read: {exc}")
                return
            raise ArchiveError(f"the table that says where its data is cannot be read: {exc}") from None
        self._table_left -= len(raw)
        if len(raw) < size or size % ENTRY and not cut:
            self.problems.append(f"the table of data{of} ends after {len(raw)} of {size} bytes")
        lists: list[tuple[bytes, Resource]] = []
        run = None
        for at in range(0, len(raw) - ENTRY + 1, ENTRY):
            part, = struct.unpack_from("<H", raw, at + 24)
            sha1, blob = raw[at + 30:at + 50], Resource.at(raw, at, part, one)
            if not blob.flags & IS_SOLID:
                run = None
            else:
                if run is None:
                    run = len(self._runs)
                    self._runs.append([])
                if blob.size == SOLID:
                    self._runs[run].append(blob)
                    continue
                blob = replace(blob, offset=blob.offset - one.base, size=blob.packed, run=run)
            if blob.flags & IS_METADATA:
                self.images.append(blob)
                lists.append((sha1, blob))
            else:
                if sha1 not in self.blobs or self.blobs[sha1].part != self.blobs[sha1].held and part == one.number:
                    self.blobs[sha1] = blob
                self._order.append((sha1, blob))
        for sha1, blob in lists:        # a file can have the data of one that is marked as a list of files
            self.blobs.setdefault(sha1, blob)
        self._lists += lists

    def _image_names(self) -> dict[int, str]:
        """The names of the images, from the XML at the end of the file."""
        if not 0 < self.xml.size <= MAX_XML:
            return {}
        try:
            text = self._stream(self.xml).read(self.xml.size).decode("utf-16", "replace")
        except ArchiveError:
            return {}
        names, opening, at = {}, re.compile(r'<IMAGE INDEX="([0-9]{1,9})">'), 0
        while one := opening.search(text, at):
            at = text.find("</IMAGE>", one.end())
            if at < 0:
                break
            start = text.find("<NAME>", one.end(), at) + len("<NAME>")
            end = text.find("</NAME>", start, at) if start >= len("<NAME>") else -1
            if 0 < end - start <= 1000:
                names[int(one[1])] = text[start:end]
        return names

    def summary(self) -> str:
        count = len(self.images)
        text = f"Windows image (WIM; {self.method or 'not compressed'}; {count} image{'' if count == 1 else 's'})"
        if count != self.image_count:
            text += f", whose header says {self.image_count}"
        if self.parts > 1:
            text += f", {self._which()}"
        return text

    # -- the listing -------------------------------------------------------------------------------------

    def _scan(self) -> list[Member]:
        out: list[Member] = []
        self._used: set[bytes] = set()
        self._characters = self._damaged = 0
        self._unpacked, self._failed, done = 0, 0, set()
        self._security: dict[int, bytes] = {}
        self._links: list[tuple[Resource, int, Member]] = []
        self._secured = 0
        unowned = self._unowned = []
        for number, image in enumerate(self.images, 1):
            above = f"{number}/" if len(self.images) > 1 else ""
            name = self.names.get(number)
            again = image in done
            if above and not again:
                out.append(Member(stored=str(number), kind="dir", size=0, ref=number << 40,
                                  info={"note": f"image {number}" + (f", {name!r}" if name else "")}))
            elif name:
                self.label = name
            try:
                self._charge(0)
                if again:
                    raise ArchiveError("the table has the same entry for an image before it: not read again")
                done.add(image)
                if image.size > MAX_METADATA:
                    raise ArchiveError(f"its list of files is {image.size} bytes, more than the {MAX_METADATA} that are read")
                self._walk(self._unpack(image), number, above, out)
            except _TooMuch as exc:
                self.problems.append(f"image {number}: {exc}")
                break                   # of all the images
            except (ArchiveError, struct.error) as exc:
                self._damaged += 1
                if self._damaged <= MAX_SAID:
                    self.problems.append(f"image {number}: {exc}")
        if self._damaged > MAX_SAID:
            self.problems.append(f"{self._damaged - MAX_SAID} more damaged places in the lists of files")
        self._lead()
        if unowned:
            self.problems.append(f"image {unowned[0]}" + (f" and {len(unowned) - 1} more" if unowned[1:] else "") + ": the owners and "
                                 f"access of its files are not shown: the images' are more than {MAX_SECURITY} bytes")
        if self.parts > 1 and not self.images:
            self.problems.append(f"{self._which()}: the list of files is in the first part")
        self._characters = 0        # paths too long to be listed do not keep the data from being listed
        try:
            self._left(out, not self.problems)
        except _TooMuch as exc:
            self.problems.append(f"the data of no image: {exc}")
        if 1 < len(self.here) < self.parts:
            self.problems.append(f"INCOMPLETE: {self._which()} are here; files whose data is in another part are not read")
        return out

    def _charge(self, characters: int) -> None:
        """Counted before a path is made."""
        self._characters += characters + MEMBER
        if self._characters > MAX_PATHS:
            raise _TooMuch(f"its paths have more than {MAX_PATHS} characters: the rest is not listed")

    def _unpack(self, image: Resource) -> bytes:
        """An image's metadata. Each piece counts for the budget before it is unpacked, so that damage does not make the work
        free. What the table says of the size does not count, and what fails has a budget of its own: damaged entries would else
        keep the images after them from being listed."""
        if self._failed > MAX_FAILED:
            raise _TooMuch(f"the lists of files before it that cannot be unpacked took more than {MAX_FAILED} bytes: "
                           f"the rest is not listed")
        before = self._unpacked
        try:
            return self._pieces(image)
        except _TooMuch:
            raise
        except ArchiveError:
            self._failed += self._unpacked - before
            self._unpacked = before
            raise

    def _pieces(self, image: Resource) -> bytes:
        stream, data, step = self._stream(image), bytearray(), 1 << 20
        if isinstance(stream, _Chunks):
            step = self.chunk
            self._spend(min(stream.base, stream.TABLE_WINDOW * stream.entry))   # what the first piece reads of its table
        solid = isinstance(stream, _InBlocks)
        if solid:                       # it costs what lies before it too, which `read` counts
            stream.spend = self._spend
        while len(data) < image.size:
            if not solid:
                self._spend(min(step, image.size - len(data)))
            piece = stream.read(min(step, image.size - len(data)))
            if not piece:
                raise ArchiveError(f"its list of files ends after {len(data)} of {image.size} bytes")
            data += piece
        return bytes(data)

    def _spend(self, size: int) -> None:
        self._unpacked += size
        if self._unpacked > MAX_METADATA_ALL:
            raise _TooMuch(f"the images' lists of files are more than the {MAX_METADATA_ALL} bytes that are read: "
                           f"the rest is not listed")

    def _take(self, size: int) -> None:
        """Counted before the bytes are read, so what a damaged entry cost counts too."""
        self._left_of_it -= size
        if self._left_of_it < 0:
            raise _Over("its list of files is damaged: lists lie over each other")

    def _damage(self, number: int, path: str, why: str) -> None:
        self._damaged += 1
        if self._damaged <= MAX_SAID:
            self.problems.append(f"image {number}: the list of {'/' + path[:200]} {why}")

    def _walk(self, data: bytes, number: int, above: str, out: list[Member]) -> None:
        """The tree of one image's metadata. No entry is read twice, and what all of them take is no more than the
        metadata's own size: lists that lie over each other could else be read for ever."""
        total, = struct.unpack_from("<I", data)
        root = max(8, -(-total // 8) * 8)
        if root + DENTRY > len(data):
            raise ArchiveError("its list of files does not begin inside its metadata")
        if self._secured + total > MAX_SECURITY:
            self._unowned.append(number)
        elif total > 8:                 # else a table of none
            self._secured += total
            self._security[number] = data[:total]
        first, = struct.unpack_from("<Q", data, root + 16)
        todo, seen = [(first, above)] if first else [], set()
        self._left_of_it = len(data)
        while todo:
            at, path = todo.pop()
            while True:
                if at + 8 > len(data):
                    self._damage(number, path, "runs past the metadata")
                    break
                length, = struct.unpack_from("<Q", data, at)
                if length < DENTRY:             # 0 ends a list
                    if length not in (0, 8):
                        self._damage(number, path, f"is damaged at byte {at}")
                    break
                if at in seen or at + length > len(data):
                    self._damage(number, path, f"is damaged at byte {at}")
                    break
                seen.add(at)
                try:
                    after = self._entry(data, at, length, number, path, out, todo)
                except (_TooMuch, _Over):
                    raise
                except (ArchiveError, struct.error):    # the other folders' lists are read all the same
                    self._damage(number, path, f"is damaged at byte {at}")
                    after = -(-(at + length) // 8) * 8
                at = after

    def _entry(self, data: bytes, at: int, length: int, number: int, above: str, out: list[Member], todo: list) -> int:
        """Lists the entry at `at` and its streams; gives where the next entry is."""
        self._take(length)
        attributes, security, below = struct.unpack_from("<IiQ", data, at + 8)
        created, accessed, written = struct.unpack_from("<QQQ", data, at + 40)
        main = data[at + 64:at + 84]
        tag, = struct.unpack_from("<I", data, at + 88)
        group, = struct.unpack_from("<Q", data, at + 88)
        extra, short_size, name_size = struct.unpack_from("<HHH", data, at + 96)
        name_at = at + DENTRY
        if DENTRY + name_size > length:
            raise ArchiveError(f"the entry at byte {at} of its list of files is damaged")
        self._charge(len(above) + name_size // 2)
        name = _component(data[name_at:name_at + name_size])
        short_at = name_at + name_size + (2 if name_size else 0)
        short = data[short_at:min(short_at + short_size, at + length)].decode("utf-16-le", "backslashreplace")
        streams: list[tuple[int, str | None, bytes]] = []
        nxt = -(-(at + length) // 8) * 8
        for _ in range(extra):
            self._take(STREAM)
            size, = struct.unpack_from("<Q", data, nxt)
            stream_name, = struct.unpack_from("<H", data, nxt + 36)
            if size < STREAM + stream_name or nxt + size > len(data):
                raise ArchiveError(f"the streams of the entry at byte {at} of its list of files are damaged")
            self._take(size - STREAM)
            raw = data[nxt + STREAM:nxt + STREAM + stream_name]
            streams.append((nxt, _component(raw) if raw else None, data[nxt + 16:nxt + 36]))
            nxt = -(-(nxt + size) // 8) * 8
        unnamed = [sha1 for sha1 in (main, *(s for _, n, s in streams if n is None)) if sha1 != NONE]
        stored, info = above + name, {}
        listed = below and (below + 8 > len(data) or struct.unpack_from("<Q", data, below)[0])     # it has a list of files
        is_dir = bool(attributes & DIRECTORY)
        kind, link = "dir" if is_dir else "file", None
        if attributes & REPARSE:
            point = unnamed.pop(0) if unnamed else NONE
            if tag in (SYMLINK, JUNCTION):
                kind, link = "symlink", self._target(point, tag)
                unnamed = [point] if point != NONE else []
            else:
                info["note"] = f"a reparse point (tag 0x{tag:08x})"
                if point != NONE:       # listed: a file so marked would else look empty
                    streams.append((at + 1, "$REPARSE_POINT", point))
        elif group and not is_dir:
            info["links"] = f"group {group}"
        if attributes & ENCRYPTED:
            info["caution"] = "encrypted by Windows (EFS): these are its raw encrypted bytes, not the file's contents"
        if short:
            info["short"] = short
        if security >= 0:
            info["_descriptor"] = security
        times = dict(mtime=filetime(written), atime=filetime(accessed), btime=filetime(created), attributes=attributes)
        base = number << 40
        member = Member(stored=stored, kind=kind, size=0, ref=base + at, link=link, info=info, **times)
        if kind == "symlink" and (held := self.blobs.get(point)) and held.run is not None:
            self._links.append((held, tag, member))
        if kind != "dir":
            self._holds(member, unnamed[0] if unnamed else NONE)
        out.append(member)
        for place, stream, sha1 in streams:
            if stream is not None:
                self._charge(len(stored) + len(stream))
                named = Member(stored=f"{stored}:{stream}", kind="file", size=0, ref=base + place,
                               info={"note": "a named stream"}, **times)
                self._holds(named, sha1)
                out.append(named)
        if listed:
            # a link or a file has no list, or an empty one. One that has files is listed with them: the marks are bits that
            # anybody can set
            if kind != "dir":
                self._damage(number, stored, "is there although it is " + ("a link" if kind == "symlink" else "not marked as a folder"))
            todo.append((below, stored + "/"))
        return nxt

    def details(self, member: Member) -> list[tuple[str, str]]:
        return super().details(member) + self._owner(member)

    def _owner(self, member: Member) -> list[tuple[str, str]]:
        """Its owner and access, by its number in the image's table of security descriptors: their count, the size of each,
        and the descriptors one after the other."""
        from ..ntfsmeta import descriptor_fields

        wanted = member.info.get("_descriptor")
        table = None if wanted is None else self._security.get(member.ref >> 40)
        if table is None:
            return []
        count = struct.unpack_from("<I", table, 4)[0] if len(table) >= 8 else 0
        if wanted < count and 8 + 8 * count <= len(table):
            sizes = struct.unpack_from(f"<{wanted + 1}Q", table, 8)
            at = 8 + 8 * count + sum(sizes[:-1])
            if at + sizes[-1] <= len(table):
                return descriptor_fields(table[at:at + sizes[-1]])
        return [("access", f"its security descriptor, number {wanted} of {count}, is not in the image's table: damaged")]

    def _holds(self, member: Member, sha1: bytes, blob: Resource | None = None) -> None:
        """What the table says of a member's data: of `blob`, or of the piece with this SHA-1."""
        member.info["_sha1"] = sha1
        if sha1 == NONE and blob is None:       # an empty file
            return
        self._used.add(sha1)
        member.info["sha1"] = sha1.hex()
        blob = member.info["_blob"] = blob or self.blobs.get(sha1)
        if blob is None:
            member.info["split"] = (("its data is not in this file" if len(self.here) == 1 else "its data is not here")
                                    + (f", {self._which()}" if self.parts > 1 else "") + ", and its size is not known")
            return
        member.size = blob.size
        if blob.run is not None:
            member.info["solid"] = f"in a solid block with other files, at byte {blob.offset} of what it holds"
        else:
            member.info["packed"] = blob.packed
            member.info["method"] = self.method if blob.flags & IS_COMPRESSED else "stored"
        if blob.run is not None:
            member.info["method"] = self.method or "stored"
        if blob.part != blob.held:      # a set's parts name their own data only, as DISM writes them
            member.info["caution"] = (f"the table says that its data is in part {blob.part} of a set, and this file is part "
                                      f"{blob.held}: what is read is what this file has at that place; compare its SHA-1")
        if not blob.flags & IS_SOLID and blob.offset + blob.packed > self._end_of(blob):
            member.info["cut"] = "the file ends before the end of its data"

    def _target(self, sha1: bytes, tag: int) -> str | None:
        """Where a symbolic link or a junction leads, from its reparse data."""
        blob = self.blobs.get(sha1)
        if blob is None or blob.size > MAX_REPARSE or blob.run is not None:     # those in solid blocks: _lead
            return None
        return self._leads(blob, tag)

    def _lead(self) -> None:
        """Where the links whose data is in solid blocks lead: in the order of the blocks, as far as MAX_LINKS goes."""
        left, known = MAX_LINKS, {}

        def spend(size: int) -> None:
            nonlocal left
            if size > left:
                raise _Far("it is far into a solid block")
            left -= size

        for blob, tag, member in sorted(self._links, key=lambda one: (one[0].run, one[0].offset)):
            if (blob, tag) not in known:
                try:
                    known[blob, tag] = self._leads(blob, tag, spend) if blob.size <= MAX_REPARSE else None
                except _Far:
                    member.info["note"] = "where it leads was not read: that is far into a solid block; `cat` gives its data"
                    continue
            member.link = known[blob, tag]

    def _leads(self, blob: Resource, tag: int, spend=None) -> str | None:
        try:
            stream = self._stream(blob)
            if spend is not None:
                stream.spend = spend
            raw = stream.read(blob.size)
            place, size, shown, shown_size = struct.unpack_from("<HHHH", raw)
        except _Far:
            raise
        except (ArchiveError, struct.error):
            return None
        names = 12 if tag == SYMLINK else 8
        for start, length in ((shown, shown_size), (place, size)):
            if length:
                return raw[names + start:names + start + length].decode("utf-16-le", "backslashreplace")
        return None

    def _left(self, out: list[Member], whole: bool) -> None:
        """The data that no file listed has, and the images' lists of files as they are: what is marked as one can be other
        data, and one can hold more than the files it gives. `whole`: all the lists were read."""
        used, done = frozenset(self._used), set()       # by the files: before the lists here are noted as used
        for n, (sha1, blob) in enumerate(self._lists):
            if blob not in done:
                done.add(blob)
                self._charge(0)
                member = Member(stored=f"{LISTS}/{n + 1}", kind="file", size=0, ref=LEFT_REF + len(self._order) + n,
                                info={"note": f"the list of files of image {n + 1}, as the WIM has it (WIM metadata)"})
                self._holds(member, sha1, blob)
                out.append(member)
        for n, (sha1, blob) in enumerate(self._order):
            again = blob is not self.blobs[sha1]
            if sha1 not in used or again:       # (a SHA-1 of zeros is never in `used`)
                self._charge(0)
                member = Member(stored=f"{UNREFERENCED}/{sha1.hex()}", kind="file", size=0, ref=LEFT_REF + n, info={
                    "note": "the table of data has another piece with this SHA-1 too: files are read from that one" if again else
                            "no file of an image has this data: its name is not in the WIM" if whole else
                            "no file that could be listed has this data; the lists of files were not all read"})
                self._holds(member, sha1, blob)
                out.append(member)

    # -- reading -----------------------------------------------------------------------------------------

    def _end_of(self, blob: Resource) -> int:
        return self.end if blob.end is None else blob.end

    def _stream(self, blob: Resource):
        from ..disk import SubFile
        from ..optical import RunStream

        if blob.run is not None:
            return _InBlocks(self, blob)
        if blob.flags & IS_SPANNED:
            raise ArchiveError("its data is spread over several files")
        if blob.offset + blob.packed > self._end_of(blob):
            raise ArchiveError(f"the file ends at byte {self._end_of(blob)}, before the end of this data "
                               f"({blob.offset + blob.packed})")
        if not blob.flags & IS_COMPRESSED or blob.packed == blob.size:
            if blob.packed != blob.size:
                raise ArchiveError(f"stored data whose size is given as {blob.packed} and as {blob.size} bytes")
            return RunStream(self.fh, [(blob.offset, blob.size)], blob.size)
        most = CHUNKS.get(self.method)
        if most is None or not 4096 <= self.chunk <= most or self.chunk & self.chunk - 1:
            raise ArchiveError(f"{self.method or 'unnamed'} compression in chunks of {self.chunk} bytes is not decompressed")
        return _Chunks(SubFile(self.fh, blob.offset, blob.packed), blob.size, self.method.lower(), self.chunk)

    def _open(self, member: Member):
        if member.info.get("split"):
            raise ArchiveError(member.info["split"])
        blob = member.info.get("_blob")
        if blob is None:
            return io.BytesIO(b"")
        stream = self._stream(blob)
        member.runs = [] if blob.run is not None else [(blob.offset, blob.packed)]
        return stream

    def placed(self, member: Member) -> list[tuple[int, int]]:
        blob = member.info.get("_blob")
        if blob is None or member.info.get("split") or blob.flags & (IS_SOLID | IS_SPANNED):
            return []
        return [(blob.offset, blob.packed)]

    def reading_order(self, members: list[Member]) -> list[Member]:
        """The files of solid blocks one after the other as they lie, so that no chunk is decompressed twice."""
        def place(member):
            blob = member.info.get("_blob")
            return (-1, 0) if blob is None or blob.run is None else (blob.run, blob.offset)
        return sorted(members, key=place) if self._runs else members

    def verify(self, member: Member):
        """(good, text) for the SHA-1 that the WIM records of the member's data; None if none."""
        sha1 = member.info.get("_sha1", NONE)
        if member.info.get("_blob") is None:
            return None
        made, stream = hashlib.sha1(usedforsecurity=False), self.open(member)
        while piece := stream.read(1 << 20):
            made.update(piece)
        good = made.digest() == sha1
        return good, "SHA-1 matches" if good else "its data does not have the SHA-1 that the WIM records"


def _component(raw: bytes) -> str:
    """One name of a path. What it holds cannot make another path of it: "/" is shown escaped, and so is a lone "."."""
    name = raw.decode("utf-16-le", "backslashreplace").replace("/", "\\x2F")
    return name.replace(".", "\\x2E") if name == "." else name or "\\x00"
