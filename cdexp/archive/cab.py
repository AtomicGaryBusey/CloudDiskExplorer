"""Microsoft cabinet (.cab) files, our own reader ([MS-CAB]; LZX from [MS-PATCH]).

The header, folder and file records are at the start of the cabinet, so listing needs one or two reads.
A "folder" is one compressed stream made of data blocks (CFDATA) of up to 32 KiB each; a file is a range of
its folder's output. Compression: none, MSZIP (each block a deflate stream that may use the previous block's
output as its dictionary), LZX (window 2^15 to 2^21) and Quantum, all decoded here (Quantum with a caution: see
the decoder below). The cabinets of a set are joined into one stream, so a file that continues from or into
another cabinet is read when every part is present; when a part is missing, the file is listed and reading it
is refused with that reason.

Names are UTF-8 when the attribute bit 0x80 says so, otherwise the writer's ANSI code page (taken as
Windows-1252). Times are MS-DOS times (local time of the machine that wrote the cabinet, shown as UTC).
"""

from __future__ import annotations

import io
import struct
import zlib

from . import ArchiveError, ArchiveFS, Member, dos_time
from .. import codepages, seeking

TYPES = {0: "none", 1: "MSZIP", 2: "Quantum", 3: "LZX"}
FRAME = 32768


class _Cabinet:
    """One cabinet's header, folders and where its file list is, at `base` in the (joined) stream."""

    def __init__(self, fh, base: int):
        fh.seek(base)
        head = fh.read(36)
        if len(head) < 36 or head[:4] != b"MSCF":
            raise ArchiveError("not a cabinet" if base == 0 else f"the part at offset {base} is not a cabinet")
        (self.size, files_offset, minor, major, folder_count, self.file_count, self.flags,
         self.set_id, self.index) = struct.unpack_from("<4xI4xI4xBBHHHHH", head, 4)
        self.base = base
        self.version = f"{major}.{minor}"
        self.files_offset = base + files_offset
        at = 36
        self.reserve_header = self.reserve_folder = self.reserve_data = 0
        fh.seek(base)
        block = fh.read(min(max(files_offset, 36) + 65536, 1 << 20))
        if self.flags & 4:
            self.reserve_header, self.reserve_folder, self.reserve_data = struct.unpack_from("<HBB", block, at)
            at += 4 + self.reserve_header
        self.previous = self.next = None
        if self.flags & 1:
            self.previous, at = _cstring(block, at)
            _, at = _cstring(block, at)
        if self.flags & 2:
            self.next, at = _cstring(block, at)
            _, at = _cstring(block, at)
        self.folders = []   # (offset of its first data block in the stream, number of blocks, compression)
        for _ in range(folder_count):
            start, blocks, kind = struct.unpack_from("<IHH", block, at)
            self.folders.append((base + start, blocks, kind))
            at += 8 + self.reserve_folder
        self.block = block   # the header, and the file list when it is near


class CabFS(ArchiveFS):
    kind = "cab"

    def __init__(self, fh):
        super().__init__(fh)
        from ..parts import boundaries_of

        bounds = boundaries_of(fh) or [(0, None)]
        self.cabinets = [_Cabinet(fh, base) for base, _ in bounds]
        first = self.cabinets[0]
        self.version, self.flags, self.index = first.version, first.flags, first.index
        # Folders across the set: a cabinet's first folder continues the previous cabinet's last one when the two
        # say so (flags "has previous" and "has next").
        self.folders: list[dict] = []          # {"kind": compression, "parts": [(cabinet, start, blocks)]}
        self._map: dict[tuple[int, int], int] = {}
        for i, cab in enumerate(self.cabinets):
            for f, (start, count, kind) in enumerate(cab.folders):
                if f == 0 and i and cab.flags & 1 and self.cabinets[i - 1].flags & 2 and self.folders:
                    folder = len(self.folders) - 1
                    self.folders[folder]["parts"].append((i, start, count))
                else:
                    folder = len(self.folders)
                    self.folders.append({"kind": kind, "parts": [(i, start, count)]})
                self._map[(i, f)] = folder
        self._streams: dict[int, io.RawIOBase] = {}

    def summary(self) -> str:
        kinds = sorted({TYPES.get(k & 0x0F, f"type {k & 0x0F}") + (f":{(k >> 8) & 0x1F}" if k & 0x0F == 3 else "")
                        for k in (f["kind"] for f in self.folders)})
        text = f"cabinet (version {self.version}; {', '.join(kinds) or 'empty'})"
        if len(self.cabinets) > 1:
            text += f", a set of {len(self.cabinets)} cabinets"
        elif self.flags & 3:
            text += f", cabinet {self.index + 1} of a set"
        return text

    def _scan(self) -> list[Member]:
        out, seen = [], set()
        last = len(self.cabinets) - 1
        for i, cab in enumerate(self.cabinets):
            block, at = cab.block, cab.files_offset - cab.base
            if at + 16 * cab.file_count > len(block):
                self.fh.seek(cab.files_offset)
                block, at = self.fh.read(1 << 22), 0
            for n in range(cab.file_count):
                if at + 16 > len(block):
                    self.problems.append(f"the file list ends after {n} of {cab.file_count} files")
                    break
                size, offset, folder, date, time, attrs = struct.unpack_from("<IIHHHH", block, at)
                end = block.find(b"\0", at + 16)
                if end < 0:
                    self.problems.append(f"file record {n} has no end")
                    break
                raw = block[at + 16:end]
                at = end + 1
                name = raw.decode("utf-8", "surrogateescape") if attrs & 0x80 else raw.decode("cp1252", "replace")
                split = None
                if folder in (0xFFFD, 0xFFFF):      # continued from the previous cabinet: this one's first folder
                    local = 0
                    if i == 0:
                        split = "continues from a cabinet that is not here"
                elif folder == 0xFFFE:              # continued into the next cabinet: this one's last folder
                    local = len(cab.folders) - 1
                else:
                    local = folder
                if folder in (0xFFFE, 0xFFFF) and i == last and not split:
                    split = "continues into a cabinet that is not here"
                gid = self._map.get((i, local))
                key = (gid, offset, size, raw)
                if gid is not None and key in seen:
                    continue   # the same file, listed again by the next cabinet of the set
                seen.add(key)
                m = Member(stored=name, kind="file", size=size, ref=len(out) + 1, backslash=True,
                           mtime=dos_time(date, time), attributes=attrs & 0x37)
                if not attrs & 0x80 and not raw.isascii():
                    m.info["_unnamed"] = raw, "cp1252"
                if attrs & 0x40:
                    m.info["note"] = "marked to run after extraction (attribute 0x40)"
                m.info["_folder"], m.info["_offset"] = gid, offset
                if split:
                    m.info["split"] = split
                elif gid is None:
                    m.info["note"] = f"names folder {folder}, which the cabinet does not have"
                else:
                    kind = self.folders[gid]["kind"]
                    m.info["method"] = TYPES.get(kind & 0x0F, f"type {kind & 0x0F}") + \
                        (f" (window 2^{(kind >> 8) & 0x1F})" if kind & 0x0F in (2, 3) else "")
                    if kind & 0x0F == 2:
                        m.info["caution"] = ("Quantum: a cabinet keeps no checksum of the decompressed data, and this "
                                             "decoder has been checked on one small sample only; confirm the contents "
                                             "with 7-Zip or cabextract before relying on them")
                    pieces = {c for c, _, _ in self.folders[gid]["parts"]}
                    if len(pieces) > 1:
                        m.info["volumes"] = f"in a folder over {len(pieces)} cabinets"
                out.append(m)
        return out

    def _blocks(self, folder: int):
        """The folder's data blocks in order: (pieces, packed, unpacked, checks). A block split between two
        cabinets (its first part has an unpacked size of 0) is one block of two pieces. `pieces` are (offset,
        length) of compressed bytes; `checks` are (stored checksum, the 4 size bytes it covers) per piece."""
        fh = self.fh
        pending, pending_checks = [], []
        for cabinet, start, count in self.folders[folder]["parts"]:
            reserve = self.cabinets[cabinet].reserve_data
            at = start
            for n in range(count):
                fh.seek(at)
                head = fh.read(8 + reserve)
                if len(head) < 8:
                    raise ArchiveError("cabinet data ends early")
                stored, packed, unpacked = struct.unpack_from("<IHH", head)
                payload = at + 8 + reserve
                at = payload + packed
                pending.append((payload, packed))
                pending_checks.append((stored, head[4:8]))
                if unpacked == 0 and n == count - 1:
                    continue   # split: the rest of this block starts the next cabinet's part
                yield pending, sum(p for _, p in pending), unpacked, pending_checks
                pending, pending_checks = [], []
        if pending:
            raise ArchiveError("a data block continues into a cabinet that is not here")

    def verify(self, member: Member):
        """(all good, text) for the checksums of the data blocks the member's bytes come from; None if none recorded."""
        folder = member.info.get("_folder")
        if folder is None:
            return None
        start, end = member.info["_offset"], member.info["_offset"] + member.size
        position, used = 0, []
        for pieces, _, unpacked, checks in self._blocks(folder):
            if position < end and position + unpacked > start or (member.size == 0 and position == start):
                verdicts = []
                for (offset, length), (stored, sizes) in zip(pieces, checks):
                    if stored == 0:
                        verdicts.append(None)
                        continue
                    self.fh.seek(offset)
                    verdicts.append(checksum(sizes, checksum(self.fh.read(length), 0)) == stored)
                known = [v for v in verdicts if v is not None]
                used.append(None if not known else all(known))
            position += unpacked
            if position >= end and used:
                break
        recorded = [v for v in used if v is not None]
        if not recorded:
            return None
        bad = recorded.count(False)
        if bad:
            return False, f"{bad} of {len(used)} data block(s) fail their checksum"
        if len(recorded) < len(used):   # some of its bytes come from blocks with no checksum: not all checked
            return None, (f"{len(recorded)} of {len(used)} data blocks checked (their checksums match); "
                          f"{len(used) - len(recorded)} have no checksum")
        return True, f"{len(recorded)} data block checksum(s) match"

    def _folder_stream(self, folder: int):
        stream = self._streams.get(folder)
        if stream is None:
            kind = self.folders[folder]["kind"]
            method = kind & 0x0F
            if method == 0:
                from ..optical import RunStream

                runs, size = [], 0
                for pieces, _, unpacked, _ in self._blocks(folder):
                    runs.extend(pieces)
                    size += unpacked
                stream = RunStream(self.fh, runs, size)
            elif method in (1, 2, 3):
                stream = BlockStream(self.fh, lambda: self._blocks(folder), method, (kind >> 8) & 0x1F)
            else:
                raise ArchiveError(f"{TYPES.get(method, method)} compression is not decompressed")
            self._streams[folder] = stream
        return stream

    def _open(self, member: Member):
        from ..optical import RunStream

        if member.info.get("split"):
            raise ArchiveError(f"{member.info['split']}: needs the other cabinets of the set")
        folder = member.info["_folder"]
        if folder is None:
            raise ArchiveError(member.info.get("note", "no such folder"))
        stream = self._folder_stream(folder)
        if isinstance(stream, RunStream):   # stored: map straight to the cabinet's bytes
            runs, position, want, end = [], 0, member.info["_offset"], member.info["_offset"] + member.size
            for offset, length in stream.runs:
                lo, hi = max(want, position), min(end, position + length)
                if lo < hi:
                    runs.append((offset + lo - position, hi - lo))
                position += length
            member.runs = runs
            return RunStream(self.fh, runs, member.size)
        return RunStream(stream, [(member.info["_offset"], member.size)], member.size)


def checksum(data: bytes, seed: int) -> int:
    """The CFDATA checksum ([MS-CAB] 2.6): 32-bit little-endian words XORed, then the 1-3 bytes left over."""
    words = len(data) // 4
    value = seed
    if words:
        import array

        a = array.array("I", data[:words * 4])
        if a.itemsize != 4:
            a = array.array("L", data[:words * 4])
        if __import__("sys").byteorder == "big":
            a.byteswap()
        from functools import reduce
        from operator import xor

        value ^= reduce(xor, a, 0)
    rest = data[words * 4:]
    tail = 0
    for b in rest:
        tail = (tail << 8) | b
    return (value ^ tail) & 0xFFFFFFFF


def _cstring(block: bytes, at: int) -> tuple[str, int]:
    end = block.find(b"\0", at)
    if end < 0:
        # an unterminated name: find's -1 made the next offset 0, and the folder table was read from the header's
        # start (the engineering review's D-523)
        raise ArchiveError("a cabinet header's name runs past the header (no NUL)")
    return codepages.text(block[at:end], "cp1252"), end + 1


class BlockStream(io.RawIOBase):
    """A compressed cabinet folder, decompressed block by block. Each block's output is kept for the next block
    (MSZIP's dictionary, LZX's window); a read behind the current block starts again from the first block.

    `blocks` yields (pieces, packed, unpacked) in order, where pieces are the (offset, length) runs of the block's
    compressed bytes (two when a block is split between two cabinets of a set). It is read lazily: a folder of a
    large remote cabinet can have tens of thousands of blocks, and only those up to the wanted data are fetched."""

    def __init__(self, fh, blocks, method: int, window_bits: int, size: int | None = None):
        from .stream import Prefetcher

        self.fh, self.method, self.window_bits = fh, method, window_bits
        self._iter = iter(blocks())
        self.known: list = []          # blocks found so far
        self.starts: list[int] = []
        self._end = 0                  # unpacked bytes covered by the known blocks
        self._done = False
        self.size = size if size is not None else 1 << 62
        self._ahead = Prefetcher(fh)
        from collections import OrderedDict

        self._frames: OrderedDict[int, bytes] = OrderedDict()   # recently decoded blocks, so reading back is free
        self.pos = 0
        self._reset()

    KEEP = 512   # decoded blocks kept (16 MiB)
    SPACING = 256          # blocks between saved decoder states, at first (8 MiB of output)
    CHECKPOINTS = 16       # saved states at most (each up to a 2 MiB window); past that, the spacing doubles

    def _reset(self):
        self.next_block = 0
        self.history = b""            # MSZIP: the previous block's output
        self.lzx = LzxDecoder(self.window_bits) if self.method == 3 else \
            QuantumDecoder(self.window_bits) if self.method == 2 else None
        if not hasattr(self, "_states"):
            # decoder states saved every `_spacing` blocks: a read behind the kept blocks restarts from the
            # nearest one, not from the folder's first block (members read out of order would otherwise decode the
            # folder again and again)
            self._states: dict[int, tuple] = {}
            self._spacing = self.SPACING

    def _checkpoint(self) -> None:
        number = self.next_block
        if number % self._spacing or number in self._states:
            return
        import copy

        self._states[number] = (self.history, copy.deepcopy(self.lzx))
        if len(self._states) > self.CHECKPOINTS:
            self._spacing *= 2
            self._states = {n: s for n, s in self._states.items() if n % self._spacing == 0}

    def _restart_before(self, index: int) -> int:
        """The block of the nearest saved state at or before `index` (0: the folder's start)."""
        return max((n for n in self._states if n <= index), default=0)

    def _restart(self, index: int) -> None:
        import copy

        number = self._restart_before(index)
        if number == 0:
            self._reset()
            return
        history, decoder = self._states[number]
        self.next_block, self.history, self.lzx = number, history, copy.deepcopy(decoder)

    def _discover(self, upto: int) -> None:
        """Find blocks until one covers unpacked offset `upto`, or there are no more."""
        while not self._done and self._end <= upto:
            try:
                block = next(self._iter)
            except StopIteration:
                self._done = True
                self.size = min(self.size, self._end)
                return
            self.known.append(block)
            self.starts.append(self._end)
            self._end += block[2]

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        self.pos = seeking.position(self.pos, self.size, offset, whence)
        return self.pos

    def _decode_next(self) -> bytes:
        index = self.next_block
        pieces, packed, unpacked = self.known[index][:3]
        data = b""
        for offset, length in pieces:
            self._ahead.need(offset, None)
            self.fh.seek(offset)
            data += self.fh.read(length)
        if len(data) < packed:
            raise ArchiveError("cabinet data ends early")
        if self.method == 1:
            if data[:2] != b"CK":
                raise ArchiveError(f"MSZIP block {index} lacks its CK signature")
            try:
                d = zlib.decompressobj(-15, zdict=self.history) if self.history else zlib.decompressobj(-15)
                # one byte more than declared shows a block that inflates past its size, without inflating the
                # rest of it (a 1000:1 deflate bomb behind a small declared size)
                out = d.decompress(data[2:], unpacked + 1)
            except zlib.error as exc:
                raise ArchiveError(f"MSZIP block {index}: {exc}") from None
            self.history = out[-32768:]
        else:
            out = self.lzx.frame(data, unpacked)
        if len(out) != unpacked:
            raise ArchiveError(f"block {index} gave {len(out)} bytes, not {unpacked}")
        self.next_block += 1
        return out

    def readinto(self, buffer):
        from bisect import bisect_right

        done, want = 0, len(buffer)
        while done < want:
            self._discover(self.pos)
            if self.pos >= self._end:
                break
            index = bisect_right(self.starts, self.pos) - 1
            block = self._frames.get(index)
            if block is not None:
                self._frames.move_to_end(index)
            else:
                if index < self.next_block or self._restart_before(index) > self.next_block:
                    self._restart(index)   # from the nearest saved decoder state at or before the block
                while self.next_block <= index:
                    number = self.next_block
                    decoded = self._decode_next()
                    self._frames[number] = decoded
                    if len(self._frames) > self.KEEP:
                        self._frames.popitem(last=False)
                    self._checkpoint()
                block = self._frames[index]
            inside = self.pos - self.starts[index]
            chunk = block[inside:inside + want - done]
            if not chunk:
                break
            buffer[done:done + len(chunk)] = chunk
            done += len(chunk)
            self.pos += len(chunk)
        return done


# -- LZX as cabinets use it ([MS-PATCH] 2.2-2.5; the window and slot rules as in libmspack's lzxd.c) --------------

NUM_CHARS, MIN_MATCH, NUM_PRIMARY_LENS, NUM_LEN_SYMS, PRECODE_SYMS = 256, 2, 7, 249, 20
SLOTS = {15: 30, 16: 32, 17: 34, 18: 36, 19: 38, 20: 42, 21: 50}
_BASE, _EXTRA = [], []
_value = 0
for _slot in range(51):
    _bits = min(17, max(0, _slot // 2 - 1)) if _slot >= 2 else 0
    _BASE.append(_value)
    _EXTRA.append(_bits)
    _value += 1 << _bits


class _Bits:
    """16-bit little-endian words, read most significant bit first; continues across frames."""

    def __init__(self):
        self.data, self.pos, self.buf, self.count = b"", 0, 0, 0

    def feed(self, data: bytes) -> None:
        """The next frame's bytes. Words loaded from past the end of the last ones were zeros standing in for
        bytes not given yet: drop them (they are the newest bits), so this data continues the stream."""
        past = self.pos - len(self.data)
        if past > 0 and self.count:
            dropped = min(self.count, past * 8)
            self.buf >>= dropped
            self.count -= dropped
        self.data, self.pos = data, 0

    def ensure(self, n: int) -> None:
        while self.count < n:
            d, p = self.data, self.pos
            w = (d[p] | (d[p + 1] << 8)) if p + 1 < len(d) else (d[p] if p < len(d) else 0)
            self.pos = p + 2
            self.buf = ((self.buf << 16) | w) & ((1 << 64) - 1)
            self.count += 16

    def read(self, n: int) -> int:
        if n == 0:
            return 0
        self.ensure(n)
        self.count -= n
        return (self.buf >> self.count) & ((1 << n) - 1)

    def align_bytes(self) -> None:
        """Before an uncompressed block: skip 1 to 16 bits (16 when already on a word boundary), then give back
        the whole words already loaded into the buffer, so raw bytes are read from the right place."""
        partial = self.count % 16
        if partial:
            self.count -= partial
        elif self.count >= 16:
            self.count -= 16
        else:
            self.pos += 2
        self.pos -= self.count // 8
        self.count, self.buf = 0, 0

    def align_frame(self) -> None:
        """At a frame's end: drop the bits left in the current 16-bit word."""
        self.count -= self.count % 16

    def raw(self, n: int) -> bytes:
        chunk = self.data[self.pos:self.pos + n]
        if len(chunk) != n:
            raise ArchiveError("LZX: uncompressed block ends early")
        self.pos += n
        return chunk


class _Huffman:
    """Canonical Huffman code with a lookup table indexed by the next `bits` bits."""

    def __init__(self, lengths: list[int], what: str):
        self.what = what
        self.bits = max(lengths) if any(lengths) else 0
        if not self.bits:
            self.table = None
            return
        size = 1 << self.bits
        table = [None] * size
        code = 0
        for length in range(1, self.bits + 1):
            span = 1 << (self.bits - length)
            for symbol, l in enumerate(lengths):
                if l == length:
                    start = code * span
                    if start + span > size:
                        raise ArchiveError(f"LZX: invalid {what} code lengths")
                    table[start:start + span] = [(symbol, length)] * span
                    code += 1
            code <<= 1
        self.table = table

    def decode(self, bits: _Bits) -> int:
        if self.table is None:
            raise ArchiveError(f"LZX: the empty {self.what} code was used")
        bits.ensure(self.bits)
        entry = self.table[(bits.buf >> (bits.count - self.bits)) & ((1 << self.bits) - 1)]
        if entry is None:
            raise ArchiveError(f"LZX: invalid {self.what} code")
        bits.count -= entry[1]
        return entry[0]


def _lengths(bits: _Bits, lengths: list[int], start: int, end: int) -> None:
    pre = _Huffman([bits.read(4) for _ in range(PRECODE_SYMS)], "pretree")
    i = start
    while i < end:
        sym = pre.decode(bits)
        if sym < 17:
            lengths[i] = (lengths[i] - sym + 17) % 17
            i += 1
            continue
        if sym == 17:
            run, value = 4 + bits.read(4), 0
        elif sym == 18:
            run, value = 20 + bits.read(5), 0
        else:
            run = 4 + bits.read(1)
            value = (lengths[i] - pre.decode(bits) + 17) % 17
        if i + run > end:
            raise ArchiveError("LZX: a code length run passes the end of the tree")
        lengths[i:i + run] = [value] * run
        i += run


class LzxDecoder:
    """Decodes a cabinet folder's LZX stream one frame (one CFDATA block, 32 KiB of output) at a time."""

    def __init__(self, window_bits: int):
        if window_bits not in SLOTS:
            raise ArchiveError(f"LZX window 2^{window_bits} is not valid")
        self.window = 1 << window_bits
        self.main_syms = NUM_CHARS + SLOTS[window_bits] * 8
        self.main_lengths = [0] * self.main_syms
        self.len_lengths = [0] * NUM_LEN_SYMS
        self.recent = [1, 1, 1]
        self.bits = _Bits()
        self.out = bytearray()          # the window (the last `window` bytes of output)
        self.offset = 0                 # output position of out[0]
        self.header_read = False
        self.e8_size = 0
        self.frames = 0
        self.block_type = 0
        self.block_left = 0
        self.main = self.lengths = self.aligned = None

    def _block_header(self) -> None:
        b = self.bits
        self.block_type = b.read(3)
        self.block_left = (b.read(16) << 8) | b.read(8)
        if self.block_type == 2:
            self.aligned = _Huffman([b.read(3) for _ in range(8)], "aligned offset")
        if self.block_type in (1, 2):
            _lengths(b, self.main_lengths, 0, NUM_CHARS)
            _lengths(b, self.main_lengths, NUM_CHARS, self.main_syms)
            self.main = _Huffman(self.main_lengths, "main tree")
            _lengths(b, self.len_lengths, 0, NUM_LEN_SYMS)
            self.lengths = _Huffman(self.len_lengths, "length tree") if any(self.len_lengths) else None
        elif self.block_type == 3:
            b.align_bytes()
            self.recent = list(struct.unpack("<III", b.raw(12)))
        else:
            raise ArchiveError(f"LZX: invalid block type {self.block_type}")

    def frame(self, data: bytes, size: int) -> bytes:
        b = self.bits
        b.feed(data)
        if not self.header_read:
            if b.read(1):
                self.e8_size = (b.read(16) << 16) | b.read(16)
            self.header_read = True
        out = self.out
        start = self._frame_start   # a match of the previous frame may already have produced some of this one
        end = start + size
        while len(out) < end:
            if self.block_left == 0:
                if self.block_type == 3 and self._odd:
                    b.pos += 1   # an odd-sized uncompressed block is padded to a word
                self._block_header()
                self._odd = self.block_type == 3 and self.block_left & 1
                self.block_left -= self._overrun   # a match that ran past the previous block ends in this one
                self._overrun = 0
                if self.block_left < 0:
                    raise ArchiveError("LZX: a match runs past the end of a block")
            take = min(self.block_left, end - len(out))
            if self.block_type == 3:
                out += b.raw(take)
                self.block_left -= take
                continue
            target = len(out) + take
            main, aligned, recent = self.main, self.aligned if self.block_type == 2 else None, self.recent
            while len(out) < target:
                sym = main.decode(b)
                if sym < NUM_CHARS:
                    out.append(sym)
                    continue
                sym -= NUM_CHARS
                slot, header = sym >> 3, sym & 7
                length = header + MIN_MATCH
                if header == NUM_PRIMARY_LENS:
                    if self.lengths is None:
                        raise ArchiveError("LZX: a length symbol without a length tree")
                    length += self.lengths.decode(b)
                if slot == 0:
                    distance = recent[0]
                elif slot == 1:
                    distance = recent[1]
                    recent[1] = recent[0]
                    recent[0] = distance
                elif slot == 2:
                    distance = recent[2]
                    recent[2] = recent[0]
                    recent[0] = distance
                else:
                    extra = _EXTRA[slot]
                    if aligned is not None and extra >= 3:
                        distance = _BASE[slot] - 2 + (b.read(extra - 3) << 3) + aligned.decode(b)
                    else:
                        distance = _BASE[slot] - 2 + b.read(extra)
                    recent[2], recent[1], recent[0] = recent[1], recent[0], distance
                if distance <= 0 or distance > len(out):
                    raise ArchiveError("LZX: a match reaches before the start of the data")
                src = len(out) - distance
                if distance >= length:
                    out += out[src:src + length]
                else:
                    for i in range(length):
                        out.append(out[src + i])
            self.block_left -= len(out) - (target - take)
            if self.block_left < 0:   # the last match ran into the next block: counted against it
                self._overrun, self.block_left = -self.block_left, 0
        # A match may run past the frame's end (Microsoft's compressor does this; libarchive allows it): the bytes
        # beyond belong to the next frame.
        b.align_frame()
        frame = bytearray(out[start:end])
        if self.e8_size and self.frames < 32768 and size > 10:
            _undo_e8(frame, self.offset + start, self.e8_size)
        self.frames += 1
        self._frame_start = end
        if len(out) > 2 * self.window:   # keep only the window (and what the next frame already has)
            drop = min(len(out) - self.window, self._frame_start)
            del out[:drop]
            self.offset += drop
            self._frame_start -= drop
        return bytes(frame)

    _odd = False
    _frame_start = 0
    _overrun = 0


def _undo_e8(frame: bytearray, position: int, file_size: int) -> None:
    """Intel E8 call translation, undone per frame (the last 10 bytes of a frame are never translated)."""
    i, limit = 0, len(frame) - 10
    while True:
        i = frame.find(b"\xe8", i, limit)
        if i < 0:
            return
        absolute = struct.unpack_from("<i", frame, i + 1)[0]
        current = position + i
        if -current <= absolute < file_size:
            relative = absolute - current if absolute >= 0 else absolute + file_size
            struct.pack_into("<i", frame, i + 1, relative)
        i += 5


# -- Quantum (compression type 2) -----------------------------------------------------------------------------
#
# David Stafford's Quantum, as Microsoft's cabinets use it; no published specification. Written from Matthew
# Russotto's research as libmspack's qtmd.c (Stuart Caie, LGPL-2.1) describes and implements it, consulted only:
# an adaptive arithmetic coder over nine frequency models (four literal models of 64 symbols, two fixed-length
# match models, a variable-length match model with its length model, and the selector), 32 KiB frames (the coder
# restarts at each, the models carry on), offsets from position slots. Each CFDATA block may end with up to four
# padding bytes: as libmspack does, a 0xFF is added after each block's data, and after a frame the input is
# aligned to a byte and read up to that 0xFF.

QTM_FRAME = 32768
QTM_POSITION_BASE, QTM_EXTRA_BITS = [], []
_offset = 0
for _i in range(42):
    QTM_POSITION_BASE.append(_offset)
    QTM_EXTRA_BITS.append(((_i if _i >= 2 else 2) - 2) >> 1)
    _offset += 1 << QTM_EXTRA_BITS[-1]
QTM_LENGTH_BASE, QTM_LENGTH_EXTRA = [], []
_offset = 0
for _i in range(26):
    QTM_LENGTH_BASE.append(_offset)
    QTM_LENGTH_EXTRA.append(((_i if _i >= 2 else 2) - 2) >> 2)
    _offset += 1 << QTM_LENGTH_EXTRA[-1]
QTM_LENGTH_BASE.append(254)
QTM_LENGTH_EXTRA.append(0)
del _i, _offset


class _QtmModel:
    """Symbols in order of decreasing frequency, with cumulative frequencies (one more entry, 0, at the end)."""

    __slots__ = ("syms", "cum", "shifts_left")

    def __init__(self, start: int, count: int):
        self.syms = [start + i for i in range(count + 1)]
        self.cum = [count - i for i in range(count + 1)]
        self.shifts_left = 4

    def update(self) -> None:
        n = len(self.syms) - 1
        cum = self.cum
        self.shifts_left -= 1
        if self.shifts_left:
            for i in range(n - 1, -1, -1):
                cum[i] >>= 1
                if cum[i] <= cum[i + 1]:
                    cum[i] = cum[i + 1] + 1
            return
        self.shifts_left = 50
        freq = [((cum[i] - cum[i + 1]) + 1) >> 1 for i in range(n)]
        syms = self.syms
        for i in range(n - 1):   # selection sort, as the encoder does: its instability is part of the format
            for j in range(i + 1, n):
                if freq[i] < freq[j]:
                    freq[i], freq[j] = freq[j], freq[i]
                    syms[i], syms[j] = syms[j], syms[i]
        total = 0
        for i in range(n - 1, -1, -1):
            total += freq[i]
            cum[i] = total


class QuantumDecoder:
    """Decodes a cabinet folder's Quantum stream one CFDATA block at a time."""

    def __init__(self, window_bits: int):
        if not 10 <= window_bits <= 21:
            raise ArchiveError(f"Quantum window 2^{window_bits} is not valid")
        self.window = 1 << window_bits
        w = window_bits * 2
        self.literals = [_QtmModel(64 * k, 64) for k in range(4)]
        self.model4 = _QtmModel(0, min(w, 24))
        self.model5 = _QtmModel(0, min(w, 36))
        self.model6 = _QtmModel(0, w)
        self.model6len = _QtmModel(0, 27)
        self.model7 = _QtmModel(0, 7)
        self.data = bytearray()
        self.pos = 0                    # bit position in data
        self.out = bytearray()          # the window: the last `window` bytes of output, at least
        self.frame_todo = QTM_FRAME
        self.header_read = False
        self.H = self.L = self.C = 0

    def _bits(self, n: int) -> int:
        """n bits, most significant first (n <= 24)."""
        if n == 0:
            return 0
        p = self.pos
        if (p + n + 7) >> 3 > len(self.data):
            raise ArchiveError("Quantum data ends early")
        i = p >> 3
        chunk = int.from_bytes(self.data[i:i + 4].ljust(4, b"\0"), "big")
        self.pos = p + n
        return (chunk >> (32 - (p & 7) - n)) & ((1 << n) - 1)

    def _symbol(self, model: _QtmModel) -> int:
        H, L, C = self.H, self.L, self.C
        cum = model.cum
        rng = ((H - L) & 0xFFFF) + 1
        symf = (((C - L + 1) * cum[0] - 1) // rng) & 0xFFFF
        i = 1
        n = len(cum) - 1
        while i < n and cum[i] > symf:
            i += 1
        sym = model.syms[i - 1]
        rng = (H - L) + 1
        total = cum[0]
        H = (L + (cum[i - 1] * rng) // total - 1) & 0xFFFF
        L = (L + (cum[i] * rng) // total) & 0xFFFF
        for k in range(i):
            cum[k] += 8
        if cum[0] > 3800:
            model.update()
        while True:
            if (L & 0x8000) != (H & 0x8000):
                if (L & 0x4000) and not (H & 0x4000):   # underflow
                    C ^= 0x4000
                    L &= 0x3FFF
                    H |= 0x4000
                else:
                    break
            L = (L << 1) & 0xFFFF
            H = ((H << 1) | 1) & 0xFFFF
            C = ((C << 1) | self._bits(1)) & 0xFFFF
        self.H, self.L, self.C = H, L, C
        return sym

    def frame(self, data: bytes, size: int) -> bytes:
        self.data = self.data[self.pos >> 3:] + data + b"\xff"
        self.pos &= 7
        start = len(self.out)
        out = self.out
        while len(out) - start < size:
            if not self.header_read:
                self.H, self.L, self.C = 0xFFFF, 0, self._bits(16)
                self.header_read = True
            goal = min(start + size, len(out) + self.frame_todo)
            while len(out) < goal:
                selector = self._symbol(self.model7)
                if selector < 4:
                    out.append(self._symbol(self.literals[selector]))
                    self.frame_todo -= 1
                    continue
                if selector == 4:
                    slot = self._symbol(self.model4)
                    offset = QTM_POSITION_BASE[slot] + self._bits(QTM_EXTRA_BITS[slot]) + 1
                    length = 3
                elif selector == 5:
                    slot = self._symbol(self.model5)
                    offset = QTM_POSITION_BASE[slot] + self._bits(QTM_EXTRA_BITS[slot]) + 1
                    length = 4
                elif selector == 6:
                    slot = self._symbol(self.model6len)
                    length = QTM_LENGTH_BASE[slot] + self._bits(QTM_LENGTH_EXTRA[slot]) + 5
                    slot = self._symbol(self.model6)
                    offset = QTM_POSITION_BASE[slot] + self._bits(QTM_EXTRA_BITS[slot]) + 1
                else:
                    raise ArchiveError(f"Quantum: selector {selector}")
                if offset > len(out) or offset > self.window:
                    raise ArchiveError("Quantum: a match before the start of the data")
                if length > self.frame_todo:
                    raise ArchiveError("Quantum: a match runs past the end of its frame")
                for _ in range(length):   # byte by byte: the source may overlap what is being written
                    out.append(out[-offset])
                self.frame_todo -= length
            if self.frame_todo == 0:
                self.pos = (self.pos + 7) & ~7
                while True:
                    if (self.pos >> 3) >= len(self.data):
                        raise ArchiveError("Quantum: no 0xFF after a frame")
                    if self._bits(8) == 0xFF:
                        break
                self.header_read = False
                self.frame_todo = QTM_FRAME
            if len(out) - start > size:
                raise ArchiveError("Quantum: the block decodes to more than its size")
        result = bytes(out[start:start + size])
        if len(out) > 2 * self.window + QTM_FRAME:
            del out[:len(out) - self.window]
        return result
