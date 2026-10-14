"""Microsoft cabinet (.cab) files, our own reader ([MS-CAB]; LZX from [MS-PATCH]).

The header, folder and file records are at the start of the cabinet, so listing needs one or two reads.
A "folder" is one compressed stream made of data blocks (CFDATA) of up to 32 KiB each; a file is a range of
its folder's output. Compression: none, MSZIP (each block a deflate stream that may use the previous block's
output as its dictionary) and LZX (window 2^15 to 2^21; decoded here). Quantum is listed, not read. Files that
continue from or into another cabinet of a set are listed, not read.

Names are UTF-8 when the attribute bit 0x80 says so, otherwise the writer's ANSI code page (taken as
Windows-1252). Times are MS-DOS times (local time of the machine that wrote the cabinet, shown as UTC).
"""

from __future__ import annotations

import io
import struct
import zlib

from . import ArchiveError, ArchiveFS, Member, dos_time

TYPES = {0: "none", 1: "MSZIP", 2: "Quantum", 3: "LZX"}
FRAME = 32768


class CabFS(ArchiveFS):
    kind = "cab"

    def __init__(self, fh):
        super().__init__(fh)
        fh.seek(0)
        head = fh.read(36)
        if len(head) < 36 or head[:4] != b"MSCF":
            raise ArchiveError("not a cabinet")
        (self.size, self.files_offset, minor, major, self.folder_count, self.file_count, self.flags,
         self.set_id, self.index) = struct.unpack_from("<4xI4xI4xBBHHHHH", head, 4)
        self.version = f"{major}.{minor}"
        at = 36
        self.reserve_header = self.reserve_folder = self.reserve_data = 0
        fh.seek(0)
        block = fh.read(min(max(self.files_offset, 36) + 65536, 1 << 20))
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
        self.folders = []
        for _ in range(self.folder_count):
            start, blocks, kind = struct.unpack_from("<IHH", block, at)
            self.folders.append((start, blocks, kind))
            at += 8 + self.reserve_folder
        self._block = block
        self._streams: dict[int, io.RawIOBase] = {}

    def summary(self) -> str:
        kinds = sorted({TYPES.get(k & 0x0F, f"type {k & 0x0F}") + (f":{(k >> 8) & 0x1F}" if k & 0x0F == 3 else "")
                        for _, _, k in self.folders})
        text = f"cabinet (version {self.version}; {', '.join(kinds) or 'empty'})"
        if self.flags & 3:
            text += f", cabinet {self.index + 1} of a set"
        return text

    def _scan(self) -> list[Member]:
        block, at = self._block, self.files_offset
        if at + 16 * self.file_count > len(block):
            self.fh.seek(at)
            block, at = self.fh.read(1 << 22), 0
        out = []
        for n in range(self.file_count):
            if at + 16 > len(block):
                self.problems.append(f"the file list ends after {n} of {self.file_count} files")
                break
            size, offset, folder, date, time, attrs = struct.unpack_from("<IIHHHH", block, at)
            end = block.find(b"\0", at + 16)
            if end < 0:
                self.problems.append(f"file record {n} has no end")
                break
            raw = block[at + 16:end]
            at = end + 1
            name = raw.decode("utf-8", "surrogateescape") if attrs & 0x80 else raw.decode("cp1252", "replace")
            m = Member(stored=name, kind="file", size=size, ref=n + 1, backslash=True, mtime=dos_time(date, time),
                       attributes=attrs & 0x37)   # read-only, hidden, system, archive (0x40 run after extract, 0x80 UTF-8)
            if attrs & 0x40:
                m.info["note"] = "marked to run after extraction (attribute 0x40)"
            m.info["_folder"], m.info["_offset"] = folder, offset
            if folder >= 0xFFFD:
                m.info["split"] = {0xFFFD: "continues from the previous cabinet",
                                   0xFFFE: "continues into the next cabinet",
                                   0xFFFF: "continues from the previous cabinet into the next"}[folder]
            elif folder < len(self.folders):
                kind = self.folders[folder][2]
                m.info["method"] = TYPES.get(kind & 0x0F, f"type {kind & 0x0F}") + \
                    (f" (window 2^{(kind >> 8) & 0x1F})" if kind & 0x0F == 3 else "")
            else:
                m.info["note"] = f"names folder {folder}, which the cabinet does not have"
            out.append(m)
        return out

    def _blocks(self, folder: int):
        """The folder's data blocks: (offset of the payload, packed size, unpacked size)."""
        start, count, _ = self.folders[folder]
        out, at = [], start
        fh = self.fh
        fh.seek(at)
        for _ in range(count):
            head = fh.read(8 + self.reserve_data)
            if len(head) < 8:
                raise ArchiveError("cabinet data ends early")
            _, packed, unpacked = struct.unpack_from("<IHH", head)
            payload = at + 8 + self.reserve_data
            out.append((payload, packed, unpacked))
            at = payload + packed
            fh.seek(at)
        return out

    def verify(self, member: Member):
        """(all good, text) for the checksums of the data blocks the member's bytes come from; None if none recorded."""
        folder = member.info.get("_folder")
        if folder is None or folder >= len(self.folders):
            return None
        sums = self._block_sums(folder)
        start, end = member.info["_offset"], member.info["_offset"] + member.size
        position, used = 0, []
        for (_, _, unpacked), verdict in zip(self._blocks(folder), sums):
            if position < end and position + unpacked > start or (member.size == 0 and position == start):
                used.append(verdict)
            position += unpacked
        recorded = [v for v in used if v is not None]
        if not recorded:
            return None
        bad = recorded.count(False)
        if bad:
            return False, f"{bad} of {len(used)} data block(s) fail their checksum"
        return True, f"{len(recorded)} data block checksum(s) match"

    def _block_sums(self, folder: int) -> list:
        """Per data block of the folder: True/False for its checksum, None when the cabinet left it zero."""
        cached = getattr(self, "_sums", {}).get(folder)
        if cached is not None:
            return cached
        start, count, _ = self.folders[folder]
        out, at = [], start
        for _ in range(count):
            self.fh.seek(at)
            head = self.fh.read(8 + self.reserve_data)
            stored, packed, unpacked = struct.unpack_from("<IHH", head)
            data = self.fh.read(packed)
            if stored == 0:
                out.append(None)
            else:
                out.append(checksum(head[4:8], checksum(data, 0)) == stored)
            at += 8 + self.reserve_data + packed
        self._sums = getattr(self, "_sums", {})
        self._sums[folder] = out
        return out

    def _folder_stream(self, folder: int):
        stream = self._streams.get(folder)
        if stream is None:
            kind = self.folders[folder][2]
            method = kind & 0x0F
            blocks = self._blocks(folder)
            if method == 0:
                from ..optical import RunStream

                stream = RunStream(self.fh, [(o, u) for o, _, u in blocks], sum(u for _, _, u in blocks))
            elif method in (1, 3):
                stream = BlockStream(self.fh, blocks, method, (kind >> 8) & 0x1F)
            else:
                raise ArchiveError(f"{TYPES.get(method, method)} compression is not decompressed")
            self._streams[folder] = stream
        return stream

    def _open(self, member: Member):
        from ..optical import RunStream

        if member.info.get("split"):
            raise ArchiveError(f"{member.info['split']}: needs the other cabinets of the set")
        folder = member.info["_folder"]
        if folder >= len(self.folders):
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
    return block[at:end].decode("cp1252", "replace"), end + 1


class BlockStream(io.RawIOBase):
    """A compressed cabinet folder, decompressed block by block. Each block's output is kept for the next block
    (MSZIP's dictionary, LZX's window); a read behind the current block starts again from the first block."""

    def __init__(self, fh, blocks, method: int, window_bits: int):
        self.fh, self.blocks, self.method, self.window_bits = fh, blocks, method, window_bits
        self.starts = []
        total = 0
        for _, _, unpacked in blocks:
            self.starts.append(total)
            total += unpacked
        self.size = total
        self.pos = 0
        self._reset()

    def _reset(self):
        self.next_block = 0
        self.current = (-1, b"")      # (block index, its output)
        self.history = b""            # MSZIP: the previous block's output
        self.lzx = LzxDecoder(self.window_bits) if self.method == 3 else None

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        self.pos = offset if whence == io.SEEK_SET else self.pos + offset if whence == io.SEEK_CUR else self.size + offset
        return self.pos

    def _decode_next(self) -> bytes:
        index = self.next_block
        offset, packed, unpacked = self.blocks[index]
        self.fh.seek(offset)
        data = self.fh.read(packed)
        if len(data) < packed:
            raise ArchiveError("cabinet data ends early")
        if self.method == 1:
            if data[:2] != b"CK":
                raise ArchiveError(f"MSZIP block {index} lacks its CK signature")
            try:
                d = zlib.decompressobj(-15, zdict=self.history) if self.history else zlib.decompressobj(-15)
                out = d.decompress(data[2:], unpacked) + d.flush()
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
        want = min(len(buffer), max(0, self.size - self.pos))
        done = 0
        while done < want:
            from bisect import bisect_right

            index = bisect_right(self.starts, self.pos) - 1
            if self.current[0] != index:
                if index < self.next_block:
                    self._reset()
                while self.next_block <= index:
                    self.current = (self.next_block, self._decode_next())
            block = self.current[1]
            inside = self.pos - self.starts[index]
            chunk = block[inside:inside + want - done]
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
            if b.count == 0:
                b.ensure(16)   # aligned already: the next 16 bits are padding
            b.count = 0
            b.buf = 0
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
        start = len(out)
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
        if len(out) != end:
            raise ArchiveError("LZX: a match runs past the end of the frame")
        b.align_frame()
        frame = bytearray(out[start:end])
        if self.e8_size and self.frames < 32768 and size > 10:
            _undo_e8(frame, self.offset + start, self.e8_size)
        self.frames += 1
        if len(out) > 2 * self.window:   # keep only the window
            drop = len(out) - self.window
            del out[:drop]
            self.offset += drop
        return bytes(frame)

    _odd = False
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
