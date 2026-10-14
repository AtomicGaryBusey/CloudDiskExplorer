"""RAR decompression: RAR 5 and RAR 2.9-4.x (LZ, filters, PPMd), ported from libarchive.

This module is a Python port of the RAR decoders in libarchive 3.7.7 (https://github.com/libarchive/libarchive):
archive_read_support_format_rar5.c (RAR 5) and archive_read_support_format_rar.c (RAR 2.9-4.x), with
archive_ppmd7.c for PPMd variant H. Those are libarchive's own decoders, written independently of RARLAB's unrar
source (whose licence forbids using it to re-create the RAR compressor). The port follows their algorithms; the
structure is Python's (a linear history buffer instead of a ring, generators instead of callbacks).

The notices of the ported files, as their licence requires:

    archive_read_support_format_rar5.c:
    Copyright (c) 2018 Grzegorz Antoniak (http://antoniak.org)
    All rights reserved.

    archive_read_support_format_rar.c:
    Copyright (c) 2003-2007 Tim Kientzle
    Copyright (c) 2011 Andres Mejia
    All rights reserved.

    Redistribution and use in source and binary forms, with or without modification, are permitted provided that
    the following conditions are met:
    1. Redistributions of source code must retain the above copyright notice, this list of conditions and the
       following disclaimer.
    2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the
       following disclaimer in the documentation and/or other materials provided with the distribution.

    THIS SOFTWARE IS PROVIDED BY THE AUTHOR(S) ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
    LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO
    EVENT SHALL THE AUTHOR(S) BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
    DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
    PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
    LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE,
    EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

    archive_ppmd7.c: "2010-03-12 : Igor Pavlov : Public domain" (from the LZMA SDK).

Evidence is hostile: every length, distance and table is checked, output stops at the member's declared size,
and a member that does not decode raises RarDataError rather than returning a guess.
"""

from __future__ import annotations

from typing import Iterator


class RarDataError(Exception):
    pass


# -- Huffman tables (create_decode_tables / decode_number, shared by both formats) -----------------------------

class Table:
    """A canonical Huffman decoder: the quick table for codes up to `quick` bits, then a search by length."""

    __slots__ = ("size", "quick", "dlen", "dpos", "dnum", "qlen", "qnum")

    def __init__(self, lengths, quick: int):
        size = len(lengths)
        self.size, self.quick = size, quick
        lc = [0] * 16
        for n in lengths:
            lc[n & 15] += 1
        lc[0] = 0
        dlen, dpos = [0] * 16, [0] * 16
        upper = 0
        for i in range(1, 16):
            upper += lc[i]
            dlen[i] = upper << (16 - i)
            dpos[i] = dpos[i - 1] + lc[i - 1]
            upper <<= 1
        fill = list(dpos)
        dnum = [0] * size
        for i, n in enumerate(lengths):
            n &= 15
            if n:
                dnum[fill[n]] = i
                fill[n] += 1
        qlen, qnum = [0] * (1 << quick), [0] * (1 << quick)
        cur = 1
        for code in range(1 << quick):
            field = code << (16 - quick)
            while cur < 16 and field >= dlen[cur]:
                cur += 1
            qlen[code] = cur
            pos = dpos[cur & 15] + ((field - dlen[cur - 1]) >> (16 - cur))
            qnum[code] = dnum[pos] if cur < 16 and pos < size else 0
        self.dlen, self.dpos, self.dnum, self.qlen, self.qnum = dlen, dpos, dnum, qlen, qnum


# -- RAR 5 ------------------------------------------------------------------------------------------------------

NC5, DC5, LDC5, RC5, BC5 = 306, 64, 16, 44, 20
FILTER_DELTA, FILTER_E8, FILTER_E8E9, FILTER_ARM = 0, 1, 2, 3


class Rar5:
    """One RAR 5 decompression stream. For a solid archive the same object decodes every member in order: the
    history, the tables and the distance cache carry over from one member to the next."""

    def __init__(self):
        self.hist = bytearray()   # unfiltered output (the LZ window), from absolute position self.base
        self.base = 0
        self.tables = None
        self.dist = [0, 0, 0, 0]
        self.last_len = 0
        self.window = 0

    def member(self, read, unpacked: int, dict_size: int, solid: bool) -> Iterator[bytes]:
        """Decode one member: `read(n)` gives its compressed bytes in order (across volumes). Yields output."""
        if dict_size > 1 << 32:
            raise RarDataError("dictionary larger than 4 GiB")
        if not solid:
            self.hist, self.base, self.tables = bytearray(), 0, None
            self.dist, self.last_len = [0, 0, 0, 0], 0
        self.window = max(self.window, dict_size) if solid else dict_size
        start = self.base + len(self.hist)   # absolute position of this member's first byte
        self.member_start, self.filter_end = start, 0
        filters: list[tuple[int, int, int, int]] = []   # (start, length, type, channels), absolute
        written = start
        end = start + unpacked
        last = False
        while not last:
            head = read(2)
            if not head and self.base + len(self.hist) >= end:
                break
            if len(head) < 2:
                raise RarDataError("compressed data cut short (block header)")
            flags, check = head[0], head[1]
            count = (flags >> 3) & 7
            if count > 2:
                raise RarDataError("bad block header")
            size_bytes = read(count + 1)
            if len(size_bytes) < count + 1:
                raise RarDataError("compressed data cut short (block size)")
            size = int.from_bytes(size_bytes, "little")
            if (0x5A ^ flags ^ size ^ (size >> 8) ^ (size >> 16)) & 0xFF != check:
                raise RarDataError("block header checksum error")
            block = read(size)
            if len(block) < size:
                raise RarDataError("compressed data cut short (block)")
            last = bool(flags & 0x40)
            bit_end = (size - 1) * 8 + (flags & 7) + 1 if size else 0
            p = block + bytes(8)
            pos = 0
            if flags & 0x80:
                pos = self._tables(p, size)
            elif self.tables is None:
                raise RarDataError("a block without Huffman tables comes first")
            pos = self._block(p, pos, bit_end, filters, end)
            # emit what the filters allow
            produced = self.base + len(self.hist)
            written = yield from self._emit(written, min(produced, end), filters)
            self._trim(written)
        produced = self.base + len(self.hist)
        if produced < end:
            raise RarDataError(f"compressed data ends {end - produced} bytes early")
        written = yield from self._emit(written, end, filters, final=True)
        if written != end:
            raise RarDataError("filters left data undecoded")
        if self.base + len(self.hist) > end:   # never part of a valid member: a match past its end
            del self.hist[end - self.base:]

    def _emit(self, written: int, upto: int, filters, final: bool = False):
        hist, base = self.hist, self.base
        while True:
            if filters and filters[0][0] < upto:
                f_start, f_len, f_type, f_ch = filters[0]
                if written < f_start:
                    yield bytes(hist[written - base:f_start - base])
                    written = f_start
                if f_start + f_len > base + len(hist):
                    if final:
                        raise RarDataError("a filter reaches past the end of the data")
                    return written
                if written > f_start:
                    raise RarDataError("overlapping filters")
                data = bytes(hist[f_start - base:f_start + f_len - base])
                out = _run_filter5(data, f_type, f_ch, f_start - self.member_start)
                yield out
                written = f_start + f_len
                filters.pop(0)
                continue
            if written < upto:
                yield bytes(hist[written - base:upto - base])
                written = upto
            return written

    def _trim(self, written: int):
        keep = max(self.window, 1 << 16)
        cut = min(written, self.base + len(self.hist) - keep) - self.base
        if cut > max(keep, 16 << 20):
            del self.hist[:cut]
            self.base += cut

    def _tables(self, p, size: int) -> int:
        lengths = []
        i, high = 0, True
        while len(lengths) < BC5:
            if i >= size:
                raise RarDataError("Huffman tables cut short")
            value = p[i] >> 4 if high else p[i] & 15
            if not high:
                i += 1
            high = not high
            if value == 15:
                count = p[i] >> 4 if high else p[i] & 15
                if not high:
                    i += 1
                high = not high
                if count == 0:
                    lengths.append(15)
                else:
                    lengths.extend([0] * min(count + 2, BC5 - len(lengths)))
            else:
                lengths.append(value)
        bitpos = i * 8 + (0 if high else 4)
        bc = Table(lengths, 7)
        table = []
        total = NC5 + DC5 + LDC5 + RC5
        while len(table) < total:
            if bitpos >> 3 >= size:
                raise RarDataError("Huffman tables cut short")
            num, bitpos = _decode(p, bitpos, bc)
            if num < 16:
                table.append(num)
                continue
            field = _bits16(p, bitpos)
            if num in (16, 18):
                n = (field >> 13) + 3
                bitpos += 3
            else:
                n = (field >> 9) + 11
                bitpos += 7
            if num < 18:
                if not table:
                    raise RarDataError("Huffman tables repeat a length before the first")
                table.extend([table[-1]] * min(n, total - len(table)))
            else:
                table.extend([0] * min(n, total - len(table)))
        ld = Table(table[:NC5], 10)
        dd = Table(table[NC5:NC5 + DC5], 7)
        ldd = Table(table[NC5 + DC5:NC5 + DC5 + LDC5], 7)
        rd = Table(table[NC5 + DC5 + LDC5:], 7)
        self.tables = (ld, dd, ldd, rd)
        return bitpos

    def _block(self, p, bitpos: int, bit_end: int, filters, end: int) -> int:
        ld, dd, ldd, rd = self.tables
        hist = self.hist
        dist = self.dist
        last_len = self.last_len
        base = self.base
        limit = end - base + 0x1000   # never produce much more than the member declares
        ld_dlen, ld_qlen, ld_qnum, ld_quick = ld.dlen, ld.qlen, ld.qnum, ld.quick
        ld_threshold = ld_dlen[ld_quick]
        ld_shift = 16 - ld_quick
        while bitpos < bit_end:
            i = bitpos >> 3
            field = ((p[i] << 16 | p[i + 1] << 8 | p[i + 2]) >> (8 - (bitpos & 7))) & 0xfffe
            if field < ld_threshold:
                code = field >> ld_shift
                bitpos += ld_qlen[code]
                num = ld_qnum[code]
            else:
                num, bitpos = _decode_slow(field, bitpos, ld)
            if num < 256:
                hist.append(num)
                continue
            if num >= 262:
                length, bitpos = _length5(p, bitpos, num - 262)
                slot, bitpos = _decode(p, bitpos, dd)
                if slot < 4:
                    d = 1 + slot
                else:
                    dbits = slot // 2 - 1
                    d = 1 + ((2 | (slot & 1)) << dbits)
                    if dbits >= 4:
                        if dbits > 4:
                            i = bitpos >> 3
                            v = int.from_bytes(p[i:i + 5], "big")
                            add = ((v >> (8 - (bitpos & 7))) & 0xffffffff) >> (36 - dbits)
                            bitpos += dbits - 4
                            d += add << 4
                        low, bitpos = _decode(p, bitpos, ldd)
                        d += low
                    else:
                        d += _bits16(p, bitpos) >> (16 - dbits)
                        bitpos += dbits
                if d > 0x100:
                    length += 1
                    if d > 0x2000:
                        length += 1
                        if d > 0x40000:
                            length += 1
                dist[3], dist[2], dist[1], dist[0] = dist[2], dist[1], dist[0], d
                last_len = length
                _copy(hist, d, length)
            elif num == 256:
                bitpos = self._filter(p, bitpos, filters, base + len(hist))
            elif num == 257:
                if last_len:
                    _copy(hist, dist[0], last_len)
            else:
                idx = num - 258
                d = dist[idx]
                for k in range(idx, 0, -1):
                    dist[k] = dist[k - 1]
                dist[0] = d
                slot, bitpos = _decode(p, bitpos, rd)
                length, bitpos = _length5(p, bitpos, slot)
                last_len = length
                _copy(hist, d, length)
            if len(hist) > limit:
                raise RarDataError("the data decodes to more than the member's size")
        self.last_len = last_len
        return bitpos

    def _filter(self, p, bitpos: int, filters, here: int) -> int:
        def number(bitpos):
            count = (_bits16(p, bitpos) >> 14) + 1
            bitpos += 2
            value = 0
            for k in range(count):
                value |= (_bits16(p, bitpos) >> 8) << (8 * k)
                bitpos += 8
            return value, bitpos

        start, bitpos = number(bitpos)
        length, bitpos = number(bitpos)
        kind = _bits16(p, bitpos) >> 13
        bitpos += 3
        channels = 0
        if kind == FILTER_DELTA:
            channels = (_bits16(p, bitpos) >> 11) + 1
            bitpos += 5
        start += here
        if length < 4 or length > 0x400000 or kind > FILTER_ARM:
            raise RarDataError("invalid filter")
        if start < self.filter_end:
            raise RarDataError("filters overlap")
        self.filter_end = start + length
        filters.append((start, length, kind, channels))
        return bitpos


def _bits16(p, bitpos: int) -> int:
    i = bitpos >> 3
    return ((p[i] << 16 | p[i + 1] << 8 | p[i + 2]) >> (8 - (bitpos & 7))) & 0xffff


def _decode(p, bitpos: int, t: Table):
    i = bitpos >> 3
    field = ((p[i] << 16 | p[i + 1] << 8 | p[i + 2]) >> (8 - (bitpos & 7))) & 0xfffe
    if field < t.dlen[t.quick]:
        code = field >> (16 - t.quick)
        return t.qnum[code], bitpos + t.qlen[code]
    return _decode_slow(field, bitpos, t)


def _decode_slow(field: int, bitpos: int, t: Table):
    bits = 15
    dlen = t.dlen
    for i in range(t.quick + 1, 15):
        if field < dlen[i]:
            bits = i
            break
    pos = t.dpos[bits] + ((field - dlen[bits - 1]) >> (16 - bits))
    if pos >= t.size:
        pos = 0
    return t.dnum[pos], bitpos + bits


def _length5(p, bitpos: int, code: int):
    if code < 8:
        return 2 + code, bitpos
    lbits = code // 4 - 1
    length = 2 + ((4 | (code & 3)) << lbits)
    return length + (_bits16(p, bitpos) >> (16 - lbits)), bitpos + lbits


def _copy(hist: bytearray, d: int, length: int) -> None:
    n = len(hist)
    if d > n:
        # before the start of the data: the window begins as zeros
        if d - n >= length:
            hist.extend(bytes(length))
            return
        hist.extend(bytes(d - n))
        length -= d - n
        n = len(hist)
    s = n - d
    if d >= length:
        hist += hist[s:s + length]
    else:
        pattern = hist[s:n]
        hist += (pattern * (length // d + 1))[:length]


def _run_filter5(data: bytes, kind: int, channels: int, offset: int) -> bytes:
    """`offset`: the block's position within the member (E8/E9 and ARM addresses are relative to it)."""
    n = len(data)
    if kind == FILTER_DELTA:
        out = bytearray(n)
        src = 0
        for ch in range(channels):
            prev = 0
            for dst in range(ch, n, channels):
                prev = (prev - data[src]) & 0xFF
                out[dst] = prev
                src += 1
        return bytes(out)
    out = bytearray(data)
    if kind in (FILTER_E8, FILTER_E8E9):
        file_size = 0x1000000
        i = 0
        while i < n - 4:
            b = data[i]
            i += 1
            if b == 0xE8 or (kind == FILTER_E8E9 and b == 0xE9):
                pos = (i + offset) % file_size
                addr = int.from_bytes(data[i:i + 4], "little")
                if addr & 0x80000000:
                    if not ((addr + pos) & 0x80000000):
                        out[i:i + 4] = ((addr + file_size) & 0xffffffff).to_bytes(4, "little")
                elif (addr - file_size) & 0x80000000:
                    out[i:i + 4] = ((addr - pos) & 0xffffffff).to_bytes(4, "little")
                i += 4
        return bytes(out)
    if kind == FILTER_ARM:
        for i in range(0, n - 3, 4):
            if data[i + 3] == 0xEB:
                v = int.from_bytes(data[i:i + 4], "little") & 0x00ffffff
                v = (v - (i + offset) // 4) & 0x00ffffff
                out[i:i + 4] = (v | 0xeb000000).to_bytes(4, "little")
        return bytes(out)
    raise RarDataError(f"unknown filter {kind}")


# -- RAR 2.9-4.x ------------------------------------------------------------------------------------------------

NC4, DC4, LDC4, RC4, BC4 = 299, 60, 17, 28, 20
LENGTH_BASES = (0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224)
LENGTH_BITS = (0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5)
OFFSET_BASES = (0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536, 2048, 3072,
                4096, 6144, 8192, 12288, 16384, 24576, 32768, 49152, 65536, 98304, 131072, 196608, 262144, 327680,
                393216, 458752, 524288, 589824, 655360, 720896, 786432, 851968, 917504, 983040, 1048576, 1310720,
                1572864, 1835008, 2097152, 2359296, 2621440, 2883584, 3145728, 3407872, 3670016, 3932160)
OFFSET_BITS = (0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14,
               15, 15, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18,
               18, 18)
SHORT_BASES = (0, 4, 8, 16, 32, 64, 128, 192)
SHORT_BITS = (2, 2, 3, 4, 5, 6, 6, 6)
VM_MEMORY = 0x40000
VM_WORK = 0x3C000
# The standard RarVM filter programs, known by the CRC-32 and length of their byte code (libarchive's fingerprints)
STD_DELTA, STD_E8, STD_E8E9, STD_RGB, STD_AUDIO = 0x1D0E06077D, 0x35AD576887, 0x393CD7E57E, 0x951C2C5DC8, 0xD8BC85E701


class Bits:
    """An MSB-first bit reader over `read(n)`, refilled in chunks; reading past the end gives zeros and sets
    `over` (the caller decides whether that is damage)."""

    CHUNK = 1 << 20

    def __init__(self, read):
        self.read = read
        self.buf = b""
        self.pos = 0     # bit position in buf
        self.ended = False
        self.consumed = 0   # bytes dropped from the front of buf

    def fill(self):
        i = self.pos >> 3
        more = b"" if self.ended else self.read(self.CHUNK)
        if not more:
            self.ended = True
        self.consumed += i
        self.buf = self.buf[i:] + more + (bytes(16) if self.ended else b"")
        self.pos &= 7

    def need(self, nbytes: int = 8):
        if (self.pos >> 3) + nbytes > len(self.buf):
            self.fill()

    @property
    def over(self) -> bool:
        return self.ended and (self.pos >> 3) > len(self.buf) - 16

    def bits(self, n: int) -> int:
        self.need()
        p, i = self.pos, self.pos >> 3
        v = int.from_bytes(self.buf[i:i + 4], "big")
        self.pos = p + n
        return (v >> (32 - (p & 7) - n)) & ((1 << n) - 1)

    def align(self):
        self.pos = (self.pos + 7) & ~7

    def byte(self) -> int:
        return self.bits(8)


class Rar4:
    """One RAR 2.9-4.x decompression stream (unpack version 29: LZ with Huffman codes, PPMd, RarVM filters).
    In a solid archive one object decodes every member in order."""

    def __init__(self):
        self.reset()

    def reset(self):
        self.hist, self.base = bytearray(), 0
        self.lengths = [0] * (NC4 + DC4 + LDC4 + RC4)
        self.codes = None
        self.old = [0, 0, 0, 0]
        self.last_offset = self.last_length = 0
        self.low_offset = self.low_repeats = 0
        self.progs: list[dict] = []
        self.last_filter = 0
        self.ppmd = None
        self.ppmd_valid = False
        self.is_ppmd = False
        self.escape = 2
        self.new_table = True
        self.window = 0

    def member(self, read, unpacked: int, dict_size: int, solid: bool) -> Iterator[bytes]:
        if not solid:
            self.reset()
        self.window = max(self.window, dict_size)
        br = self.br = Bits(read)
        start = self.base + len(self.hist)
        end = start + unpacked
        self.member_start, self.end = start, end
        filters: list[dict] = []
        self.filters = filters
        written = start
        self.file_done = False
        if self.ppmd is not None and not self.new_table and self.is_ppmd:
            self.ppmd.init_range(br)   # a solid member that continues a PPMd block: the model carries over
        while self.base + len(self.hist) < end and not self.file_done:
            if self.new_table:
                self._codes()
            if self.is_ppmd:
                self._ppmd_run(end)
            else:
                self._lz(end)
            if br.over:
                raise RarDataError("compressed data cut short")
            written = yield from self._emit(written, min(self.base + len(self.hist), end))
            self._trim(written)
        if self.base + len(self.hist) < end:
            raise RarDataError(f"compressed data ends {end - self.base - len(self.hist)} bytes early")
        written = yield from self._emit(written, end, final=True)
        if written != end:
            raise RarDataError("filters left data undecoded")
        if len(self.hist) + self.base > end:   # a match ran past the member's end: not part of it
            del self.hist[end - self.base:]

    def _trim(self, written: int):
        keep = max(self.window, 1 << 16)
        cut = min(written, self.base + len(self.hist) - keep) - self.base
        if cut > max(keep, 16 << 20):
            del self.hist[:cut]
            self.base += cut

    def _emit(self, written: int, upto: int, final: bool = False):
        hist, base, filters = self.hist, self.base, self.filters
        while True:
            if filters and filters[0]["start"] < upto:
                f = filters[0]
                if written < f["start"]:
                    yield bytes(hist[written - base:f["start"] - base])
                    written = f["start"]
                if f["start"] + f["length"] > base + len(hist):
                    if final:
                        raise RarDataError("a filter reaches past the end of the data")
                    return written
                if written > f["start"]:
                    raise RarDataError("overlapping filters")
                data = bytes(hist[f["start"] - base:f["start"] + f["length"] - base])
                length = f["length"]
                data = _run_filter4(f, data, f["start"] - self.member_start)
                filters.pop(0)
                while filters and filters[0]["start"] == f["start"] and filters[0]["length"] == len(data):
                    f2 = filters.pop(0)   # a chain: the next filter works on this one's output
                    data = _run_filter4(f2, data, f["start"] - self.member_start)
                yield data
                written = f["start"] + length
                continue
            if written < upto:
                yield bytes(hist[written - base:upto - base])
                written = upto
            return written

    def _codes(self):
        br = self.br
        br.align()
        self.new_table = False
        if br.bits(1):
            self._ppmd_codes()
            return
        self.is_ppmd = False
        if not br.bits(1):
            self.lengths = [0] * len(self.lengths)
        pre = []
        while len(pre) < BC4:
            n = br.bits(4)
            if n == 15:
                zeros = br.bits(4)
                if zeros:
                    pre.extend([0] * min(zeros + 2, BC4 - len(pre)))
                    continue
            pre.append(n)
        bc = Table(pre, 7)
        lengths = self.lengths
        i, total = 0, len(lengths)
        while i < total:
            v = self._sym(bc)
            if v < 16:
                lengths[i] = (lengths[i] + v) & 15
                i += 1
            elif v < 18:
                if i == 0:
                    raise RarDataError("Huffman tables repeat a length before the first")
                n = br.bits(3) + 3 if v == 16 else br.bits(7) + 11
                for _ in range(min(n, total - i)):
                    lengths[i] = lengths[i - 1]
                    i += 1
            else:
                n = br.bits(3) + 3 if v == 18 else br.bits(7) + 11
                for _ in range(min(n, total - i)):
                    lengths[i] = 0
                    i += 1
        a, b, c = NC4, NC4 + DC4, NC4 + DC4 + LDC4
        self.codes = (Table(lengths[:a], 10), Table(lengths[a:b], 7), Table(lengths[b:c], 7), Table(lengths[c:], 7))
        if br.over:
            raise RarDataError("compressed data cut short (tables)")

    def _sym(self, t: Table) -> int:
        br = self.br
        br.need()
        p, i = br.pos, br.pos >> 3
        buf = br.buf
        field = ((buf[i] << 16 | buf[i + 1] << 8 | buf[i + 2]) >> (8 - (p & 7))) & 0xfffe
        if field < t.dlen[t.quick]:
            code = field >> (16 - t.quick)
            br.pos = p + t.qlen[code]
            return t.qnum[code]
        num, br.pos = _decode_slow(field, p, t)
        return num

    def _lz(self, end: int):
        """Decode until the member's end, a new table, the end of the file, or a filter boundary is reached."""
        if self.codes is None:
            raise RarDataError("no Huffman tables")
        br = self.br
        main, offs_code, low_code, len_code = self.codes
        hist = self.hist
        old = self.old
        limit = end - self.base
        m_dlen, m_qlen, m_qnum, m_quick = main.dlen, main.qlen, main.qnum, main.quick
        m_threshold, m_shift = m_dlen[m_quick], 16 - m_quick
        budget = 1 << 20   # return now and then so output and filters move on
        while len(hist) < limit and budget > 0:
            budget -= 1
            p = br.pos
            i = p >> 3
            buf = br.buf
            if i + 8 > len(buf):
                br.fill()
                if br.over:
                    raise RarDataError("compressed data cut short")
                continue
            field = ((buf[i] << 16 | buf[i + 1] << 8 | buf[i + 2]) >> (8 - (p & 7))) & 0xfffe
            if field < m_threshold:
                code = field >> m_shift
                br.pos = p + m_qlen[code]
                sym = m_qnum[code]
            else:
                sym, br.pos = _decode_slow(field, p, main)
            if sym < 256:
                hist.append(sym)
                continue
            if sym == 256:
                if not br.bits(1):     # end of the file; the next bit: new tables for the next (solid) file
                    self.new_table = bool(br.bits(1))
                    self.file_done = True
                    return
                self.new_table = True  # new tables follow now
                return
            if sym == 257:
                self._read_filter()
                continue
            if sym == 258:
                if not self.last_length:
                    continue
                offs, length = self.last_offset, self.last_length
            elif sym <= 262:
                idx = sym - 259
                offs = old[idx]
                ls = self._sym(len_code)
                if ls >= 28:
                    raise RarDataError("bad length code")
                length = LENGTH_BASES[ls] + 2
                if LENGTH_BITS[ls]:
                    length += br.bits(LENGTH_BITS[ls])
                for k in range(idx, 0, -1):
                    old[k] = old[k - 1]
                old[0] = offs
            elif sym <= 270:
                offs = SHORT_BASES[sym - 263] + 1 + br.bits(SHORT_BITS[sym - 263])
                length = 2
                old[3], old[2], old[1], old[0] = old[2], old[1], old[0], offs
            else:
                if sym - 271 >= 28:
                    raise RarDataError("bad length code")
                length = LENGTH_BASES[sym - 271] + 3
                if LENGTH_BITS[sym - 271]:
                    length += br.bits(LENGTH_BITS[sym - 271])
                os_ = self._sym(offs_code)
                if os_ >= 60:
                    raise RarDataError("bad distance code")
                offs = OFFSET_BASES[os_] + 1
                ob = OFFSET_BITS[os_]
                if ob:
                    if os_ > 9:
                        if ob > 4:
                            offs += br.bits(ob - 4) << 4
                        if self.low_repeats > 0:
                            self.low_repeats -= 1
                            offs += self.low_offset
                        else:
                            low = self._sym(low_code)
                            if low == 16:
                                self.low_repeats = 15
                                offs += self.low_offset
                            else:
                                offs += low
                                self.low_offset = low
                    else:
                        offs += br.bits(ob)
                if offs >= 0x40000:
                    length += 1
                if offs >= 0x2000:
                    length += 1
                old[3], old[2], old[1], old[0] = old[2], old[1], old[0], offs
            self.last_offset, self.last_length = offs, length
            _copy(hist, offs, length)

    def _ppmd_codes(self):
        """A PPMd block starts (the PPMd flag bit is read): its flags, then the range decoder."""
        br = self.br
        flags = br.bits(7)
        mem = 0
        if flags & 0x20:
            mem = (br.bits(8) + 1) << 20
        init_esc = None
        if flags & 0x40:
            self.escape = init_esc = br.bits(8)
        else:
            self.escape = 2
        if flags & 0x20:
            order = (flags & 0x1F) + 1
            if order > 16:
                order = 16 + (order - 16) * 3
            if order == 1:
                raise RarDataError("bad PPMd order")
            # libarchive sets the model's initial escape estimate from the escape byte when there is one,
            # and otherwise keeps the previous model's (zero for the first)
            previous = self.ppmd.init_esc if self.ppmd is not None else 0
            self.ppmd = Ppmd7(mem, order, previous if init_esc is None else init_esc)
            self.ppmd.init_range(br)
            self.ppmd_valid = True
        else:
            if not self.ppmd_valid:
                raise RarDataError("a PPMd block continues a model that was never started")
            if init_esc is not None:
                self.ppmd.init_esc = init_esc
            self.ppmd.init_range(br)
        self.is_ppmd = True

    def _ppmd_run(self, end: int):
        ppmd, hist, br = self.ppmd, self.hist, self.br
        limit = end - self.base
        escape = self.escape
        decode = ppmd.decode_symbol
        budget = 1 << 18
        try:
            while len(hist) < limit and budget > 0:
                budget -= 1
                sym = decode()
                if sym < 0:
                    raise RarDataError("bad PPMd data")
                if sym != escape:
                    hist.append(sym)
                    continue
                code = decode()
                if code < 0:
                    raise RarDataError("bad PPMd data")
                if code == 0:          # new tables (LZ or PPMd) follow
                    self.new_table = True
                    return
                if code == 2:          # end of this file's data
                    self.file_done = True
                    return
                if code == 3:
                    raise RarDataError("RarVM filters inside PPMd data are not supported")
                if code == 4:
                    offs = 0
                    for k in (2, 1, 0):
                        v = decode()
                        if v < 0:
                            raise RarDataError("bad PPMd data")
                        offs |= v << (8 * k)
                    length = decode()
                    if length < 0:
                        raise RarDataError("bad PPMd data")
                    _copy(hist, offs + 2, length + 32)
                elif code == 5:
                    length = decode()
                    if length < 0:
                        raise RarDataError("bad PPMd data")
                    _copy(hist, 1, length + 4)
                else:
                    hist.append(sym)
                if br.over:
                    raise RarDataError("compressed data cut short")
        except ZeroDivisionError:
            raise RarDataError("bad PPMd data") from None

    def _read_filter(self):
        br = self.br
        flags = br.byte()
        length = (flags & 7) + 1
        if length == 7:
            length = br.byte() + 7
        elif length == 8:
            length = br.byte() << 8
            length |= br.byte()
        code = bytes(br.byte() for _ in range(length))
        self._parse_filter(code, flags)

    def _parse_filter(self, code: bytes, flags: int):
        m = _MemBits(code)
        if flags & 0x80:
            num = m.number()
            if num == 0:
                self.filters.clear()
                self.progs.clear()
            else:
                num -= 1
            if num > len(self.progs):
                raise RarDataError("bad filter number")
            self.last_filter = num
        else:
            num = self.last_filter
        prog = self.progs[num] if num < len(self.progs) else None
        if prog is not None:
            prog["usage"] += 1
        start = m.number() + self.base + len(self.hist)
        if flags & 0x40:
            start += 258
        length = m.number() if flags & 0x20 else (prog["old_length"] if prog else 0)
        regs = [0] * 8
        regs[4] = length
        if flags & 0x10:
            mask = m.bits(7)
            for k in range(7):
                if mask & (1 << k):
                    regs[k] = m.number()
        if prog is None:
            size = m.number()
            if size == 0 or size > 0x10000:
                raise RarDataError("bad filter program")
            program = bytes(m.bits(8) for _ in range(size))
            x = 0
            for b in program[1:]:
                x ^= b
            if x != program[0]:
                raise RarDataError("bad filter program checksum")
            import zlib

            prog = {"fingerprint": zlib.crc32(program) | (len(program) << 32), "usage": 0, "old_length": 0}
            self.progs.append(prog)
        prog["old_length"] = length
        if flags & 0x08:
            size = m.number()
            if size > 0x2000 - 0x40:
                raise RarDataError("bad filter data")
            for _ in range(size):
                m.bits(8)
        if m.at_eof:
            raise RarDataError("filter definition cut short")
        if length > VM_MEMORY:
            raise RarDataError("filter block too large")
        if self.filters and start < self.filters[-1]["start"]:
            raise RarDataError("filters out of order")
        self.filters.append({"start": start, "length": length, "fingerprint": prog["fingerprint"], "regs": regs})


class _MemBits:
    def __init__(self, data: bytes):
        self.value = int.from_bytes(data, "big") if data else 0
        self.total = len(data) * 8
        self.pos = 0
        self.at_eof = False

    def bits(self, n: int) -> int:
        if self.pos + n > self.total:
            self.at_eof = True
            return 0
        self.pos += n
        return (self.value >> (self.total - self.pos)) & ((1 << n) - 1)

    def number(self) -> int:
        kind = self.bits(2)
        if kind == 0:
            return self.bits(4)
        if kind == 1:
            v = self.bits(8)
            if v >= 16:
                return v
            return 0xFFFFFF00 | (v << 4) | self.bits(4)
        if kind == 2:
            return self.bits(16)
        return self.bits(32)


def _run_filter4(f: dict, data: bytes, pos: int) -> bytes:
    """The standard RarVM filters (libarchive's execute_filter_*). `pos`: the block's offset in the member."""
    fp, regs = f["fingerprint"], f["regs"]
    length = len(data)
    if fp in (STD_E8, STD_E8E9):
        if length > VM_WORK or length <= 4:
            raise RarDataError("bad E8 filter block")
        out = bytearray(data)
        e9 = fp == STD_E8E9
        i = 0
        while i <= length - 5:
            b = out[i]
            if b == 0xE8 or (e9 and b == 0xE9):
                cur = (pos + i + 1) & 0xffffffff
                addr = int.from_bytes(out[i + 1:i + 5], "little", signed=True)
                if addr < 0 and cur >= ((-addr) & 0xffffffff):
                    out[i + 1:i + 5] = ((addr + 0x1000000) & 0xffffffff).to_bytes(4, "little")
                elif 0 <= addr < 0x1000000:
                    out[i + 1:i + 5] = ((addr - cur) & 0xffffffff).to_bytes(4, "little")
                i += 4
            i += 1
        return bytes(out)
    if fp == STD_DELTA:
        channels = regs[0]
        if length > VM_WORK // 2:
            raise RarDataError("bad delta filter block")
        out = bytearray(length)
        src = 0
        for ch in range(channels):
            last = 0
            for idx in range(ch, length, channels):
                if src >= length:
                    raise RarDataError("bad delta filter")
                last = (last - data[src]) & 0xFF
                out[idx] = last
                src += 1
        return bytes(out)
    if fp == STD_RGB:
        stride, offset = regs[0], regs[1]
        if length > VM_WORK // 2 or stride > length or length < 3 or offset > 2:
            raise RarDataError("bad RGB filter block")
        dst = bytearray(length)
        src = 0
        for i in range(3):
            byte = 0
            prev = i - stride
            for j in range(i, length, 3):
                if src >= length:
                    raise RarDataError("bad RGB filter")
                if prev >= 0:
                    p0, p3 = dst[prev], dst[prev + 3]
                    d1 = abs(p3 - p0)
                    d2 = abs(byte - p0)
                    d3 = abs(p3 - p0 + byte - p0)
                    if d1 > d2 or d1 > d3:
                        byte = p3 if d2 <= d3 else p0
                byte = (byte - data[src]) & 0xFF
                src += 1
                dst[j] = byte
                prev += 3
        for i in range(offset, length - 2, 3):
            dst[i] = (dst[i] + dst[i + 1]) & 0xFF
            dst[i + 2] = (dst[i + 2] + dst[i + 1]) & 0xFF
        return bytes(dst)
    if fp == STD_AUDIO:
        channels = regs[0]
        if length > VM_WORK // 2:
            raise RarDataError("bad audio filter block")
        dst = bytearray(length)
        src = 0
        for i in range(channels):
            weight = [0, 0, 0]
            delta = [0, 0, 0]
            error = [0] * 7
            last_delta = last_byte = count = 0
            for j in range(i, length, channels):
                if src >= length:
                    raise RarDataError("bad audio filter")
                d = data[src] - 256 if data[src] > 127 else data[src]
                src += 1
                delta[2] = delta[1]
                delta[1] = last_delta - delta[0]
                delta[0] = last_delta
                pred = ((8 * last_byte + weight[0] * delta[0] + weight[1] * delta[1] + weight[2] * delta[2]) >> 3) & 0xFF
                byte = (pred - d) & 0xFF
                pe = d << 3
                error[0] += abs(pe)
                error[1] += abs(pe - delta[0])
                error[2] += abs(pe + delta[0])
                error[3] += abs(pe - delta[1])
                error[4] += abs(pe + delta[1])
                error[5] += abs(pe - delta[2])
                error[6] += abs(pe + delta[2])
                ld = (byte - last_byte) & 0xFF
                last_delta = ld - 256 if ld > 127 else ld
                dst[j] = last_byte = byte
                if not (count & 0x1F):
                    idx = min(range(7), key=lambda k: (error[k], k))
                    error = [0] * 7
                    if idx == 1 and weight[0] >= -16:
                        weight[0] -= 1
                    elif idx == 2 and weight[0] < 16:
                        weight[0] += 1
                    elif idx == 3 and weight[1] >= -16:
                        weight[1] -= 1
                    elif idx == 4 and weight[1] < 16:
                        weight[1] += 1
                    elif idx == 5 and weight[2] >= -16:
                        weight[2] -= 1
                    elif idx == 6 and weight[2] < 16:
                        weight[2] += 1
                count = (count + 1) & 0xFFFFFFFF
        return bytes(dst)
    raise RarDataError("a RarVM filter program that is not one of the standard ones (not supported)")


# -- PPMd variant H (archive_ppmd7.c: Igor Pavlov, public domain, after Dmitry Shkarin's PPMd var.H) -------------
#
# The model lives in one byte arena, as in the C code: contexts (12 bytes), states (6 bytes) and free-list nodes
# are at offsets into it, and the sub-allocator is reproduced exactly, since what the model predicts depends on
# when its memory runs out. RAR's range decoder (PpmdRAR_RangeDec) reads bytes from the LZ bit stream.

PPMD_NUM_INDEXES = 38
UNIT = 12
MAX_FREQ = 124
TOP = 1 << 24
BIN_SCALE = 1 << 14
INIT_BIN_ESC = (0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051)
EXP_ESCAPE = (25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2)
M32 = 0xFFFFFFFF


def _ppmd_tables():
    units2indx, indx2units = [0] * 128, [0] * PPMD_NUM_INDEXES
    k = 0
    for i in range(PPMD_NUM_INDEXES):
        step = 4 if i >= 12 else (i >> 2) + 1
        for _ in range(step):
            units2indx[k] = i
            k += 1
        indx2units[i] = k
    ns2bs = [0, 2] + [4] * 9 + [6] * (256 - 11)
    ns2indx = [0, 1, 2] + [0] * 253
    m, k = 3, 1
    for i in range(3, 256):
        ns2indx[i] = m
        k -= 1
        if k == 0:
            m += 1
            k = m - 2
    hb2flag = [0] * 0x40 + [8] * 0xC0
    return units2indx, indx2units, ns2bs, ns2indx, hb2flag


U2I, I2U, NS2BS, NS2INDX, HB2FLAG = _ppmd_tables()


class Ppmd7:
    def __init__(self, size: int, max_order: int, init_esc: int):
        if size < UNIT:
            raise RarDataError("PPMd memory too small")
        self.size = size
        self.align = 4 - (size & 3)
        self.mem = bytearray(self.align + size + UNIT)
        self.max_order = max_order
        self.init_esc = init_esc
        self.dummy_see = [0, 7, 64]
        self.hi_bits = 0
        self.restart()

    # memory accessors
    def u16(self, a):
        m = self.mem
        return m[a] | m[a + 1] << 8

    def w16(self, a, v):
        m = self.mem
        m[a] = v & 0xFF
        m[a + 1] = (v >> 8) & 0xFF

    def u32(self, a):
        m = self.mem
        return m[a] | m[a + 1] << 8 | m[a + 2] << 16 | m[a + 3] << 24

    def w32(self, a, v):
        self.mem[a:a + 4] = (v & M32).to_bytes(4, "little")

    # sub-allocator
    def insert(self, node, indx):
        self.w32(node, self.free[indx])
        self.free[indx] = node

    def remove(self, indx):
        node = self.free[indx]
        self.free[indx] = self.u32(node)
        return node

    def split(self, ptr, old, new):
        nu = I2U[old] - I2U[new]
        ptr += I2U[new] * UNIT
        i = U2I[nu - 1]
        if I2U[i] != nu:
            i -= 1
            k = I2U[i]
            self.insert(ptr + k * UNIT, nu - k - 1)
        self.insert(ptr, i)

    def glue(self):
        u16, w16, u32, w32 = self.u16, self.w16, self.u32, self.w32
        head = self.align + self.size
        n = head
        self.glue_count = 255
        for i in range(PPMD_NUM_INDEXES):
            nu = I2U[i]
            nxt = self.free[i]
            self.free[i] = 0
            while nxt:
                node = nxt
                w32(node + 4, n)      # node->Next = n
                w32(n + 8, nxt)       # NODE(n)->Prev = next
                n = nxt
                nxt = u32(node)
                w16(node, 0)          # Stamp
                w16(node + 2, nu)     # NU
        w16(head, 1)
        w32(head + 4, n)
        w32(n + 8, head)
        if self.lo != self.hi:
            w16(self.lo, 1)
        while n != head:
            node = n
            nu = u16(node + 2)
            while True:
                node2 = node + nu * UNIT
                nu += u16(node2 + 2)
                if u16(node2) != 0 or nu >= 0x10000:
                    break
                w32(u32(node2 + 8) + 4, u32(node2 + 4))   # NODE(node2->Prev)->Next = node2->Next
                w32(u32(node2 + 4) + 8, u32(node2 + 8))   # NODE(node2->Next)->Prev = node2->Prev
                w16(node + 2, nu)
            n = u32(node + 4)
        n = u32(head + 4)
        while n != head:
            node = n
            nxt = u32(node + 4)
            nu = u16(node + 2)
            while nu > 128:
                self.insert(node, PPMD_NUM_INDEXES - 1)
                nu -= 128
                node += 128 * UNIT
            i = U2I[nu - 1]
            if I2U[i] != nu:
                i -= 1
                k = I2U[i]
                self.insert(node + k * UNIT, nu - k - 1)
            self.insert(node, i)
            n = nxt

    def alloc_rare(self, indx):
        if self.glue_count == 0:
            self.glue()
            if self.free[indx]:
                return self.remove(indx)
        i = indx
        while True:
            i += 1
            if i == PPMD_NUM_INDEXES:
                nbytes = I2U[indx] * UNIT
                self.glue_count -= 1
                if self.units_start - self.text > nbytes:
                    self.units_start -= nbytes
                    return self.units_start
                return 0
            if self.free[i]:
                break
        ret = self.remove(i)
        self.split(ret, i, indx)
        return ret

    def alloc(self, indx):
        if self.free[indx]:
            return self.remove(indx)
        nbytes = I2U[indx] * UNIT
        if nbytes <= self.hi - self.lo:
            ret = self.lo
            self.lo += nbytes
            return ret
        return self.alloc_rare(indx)

    def shrink(self, old_ptr, old_nu, new_nu):
        i0, i1 = U2I[old_nu - 1], U2I[new_nu - 1]
        if i0 == i1:
            return old_ptr
        if self.free[i1]:
            ptr = self.remove(i1)
            self.mem[ptr:ptr + new_nu * UNIT] = self.mem[old_ptr:old_ptr + new_nu * UNIT]
            self.insert(old_ptr, i0)
            return ptr
        self.split(old_ptr, i0, i1)
        return old_ptr

    # model
    def restart(self):
        self.free = [0] * PPMD_NUM_INDEXES
        self.text = self.align
        self.hi = self.text + self.size
        self.lo = self.units_start = self.hi - self.size // 8 // UNIT * 7 * UNIT
        self.glue_count = 0
        self.order_fall = self.max_order
        self.run_length = self.init_rl = -(self.max_order if self.max_order < 12 else 12) - 1
        self.prev_success = 0
        self.hi -= UNIT
        c = self.min_ctx = self.max_ctx = self.hi
        self.w32(c + 8, 0)
        self.w16(c, 256)
        self.w16(c + 2, 257)
        self.found = self.lo
        self.lo += 128 * UNIT
        self.w32(c + 4, self.found)
        m = self.mem
        for i in range(256):
            s = self.found + i * 6
            m[s:s + 6] = bytes((i, 1, 0, 0, 0, 0))
        self.bin = [[(BIN_SCALE - INIT_BIN_ESC[k] // (i + 2)) & 0xFFFF for k in range(8)] * 8 for i in range(128)]
        self.see = [[[((5 * i + 10) << 3) & 0xFFFF, 3, 4] for _ in range(16)] for i in range(25)]

    def create_successors(self, skip: bool):
        mem, u32, u16 = self.mem, self.u32, self.u16
        c = self.min_ctx
        up_branch = u32(self.found + 2)
        sym = mem[self.found]
        ps = []
        if not skip:
            ps.append(self.found)
        while u32(c + 8):
            c = u32(c + 8)
            if u16(c) != 1:
                s = u32(c + 4)
                while mem[s] != sym:
                    s += 6
            else:
                s = c + 2
            successor = u32(s + 2)
            if successor != up_branch:
                c = successor
                if not ps:
                    return c
                break
            ps.append(s)
        up_sym = mem[up_branch]
        up_succ = up_branch + 1
        if u16(c) == 1:
            up_freq = mem[c + 3]
        else:
            s = u32(c + 4)
            while mem[s] != up_sym:
                s += 6
            cf = mem[s + 1] - 1
            s0 = u16(c + 2) - u16(c) - cf
            if 2 * cf <= s0:
                up_freq = 1 + (1 if 5 * cf > s0 else 0)
            else:
                up_freq = 1 + (2 * cf + 3 * s0 - 1) // (2 * s0)
            up_freq &= 0xFF
        while ps:
            if self.hi != self.lo:
                self.hi -= UNIT
                c1 = self.hi
            elif self.free[0]:
                c1 = self.remove(0)
            else:
                c1 = self.alloc_rare(0)
                if not c1:
                    return 0
            self.w16(c1, 1)
            mem[c1 + 2] = up_sym
            mem[c1 + 3] = up_freq
            self.w32(c1 + 4, up_succ)
            self.w32(c1 + 8, c)
            self.w32(ps.pop() + 2, c1)
            c = c1
        return c

    def update_model(self):
        mem, u16, u32, w16, w32 = self.mem, self.u16, self.u32, self.w16, self.w32
        fs = self.found
        f_sym, f_freq = mem[fs], mem[fs + 1]
        f_succ = u32(fs + 2)
        if f_freq < MAX_FREQ // 4 and u32(self.min_ctx + 8):
            c = u32(self.min_ctx + 8)
            if u16(c) == 1:
                s = c + 2
                if mem[s + 1] < 32:
                    mem[s + 1] += 1
            else:
                s = u32(c + 4)
                if mem[s] != f_sym:
                    s += 6
                    while mem[s] != f_sym:
                        s += 6
                    if mem[s + 1] >= mem[s - 5]:
                        mem[s - 6:s + 6] = mem[s:s + 6] + mem[s - 6:s]
                        s -= 6
                if mem[s + 1] < MAX_FREQ - 9:
                    mem[s + 1] += 2
                    w16(c + 2, u16(c + 2) + 2)
        if self.order_fall == 0:
            self.min_ctx = self.max_ctx = self.create_successors(True)
            if not self.min_ctx:
                self.restart()
                return
            w32(self.found + 2, self.min_ctx)
            return
        mem[self.text] = f_sym
        self.text += 1
        successor = self.text
        if self.text >= self.units_start:
            self.restart()
            return
        if f_succ:
            if f_succ <= successor:
                cs = self.create_successors(False)
                if not cs:
                    self.restart()
                    return
                f_succ = cs
            self.order_fall -= 1
            if self.order_fall == 0:
                successor = f_succ
                if self.max_ctx != self.min_ctx:
                    self.text -= 1
        else:
            w32(self.found + 2, successor)
            f_succ = self.min_ctx
        ns = u16(self.min_ctx)
        s0 = u16(self.min_ctx + 2) - ns - (mem[self.found + 1] - 1)
        c = self.max_ctx
        while c != self.min_ctx:
            ns1 = u16(c)
            if ns1 != 1:
                if (ns1 & 1) == 0:
                    old_nu = ns1 >> 1
                    i = U2I[old_nu - 1]
                    if i != U2I[old_nu]:
                        ptr = self.alloc(i + 1)
                        if not ptr:
                            self.restart()
                            return
                        old = u32(c + 4)
                        mem[ptr:ptr + old_nu * UNIT] = mem[old:old + old_nu * UNIT]
                        self.insert(old, i)
                        w32(c + 4, ptr)
                sf = u16(c + 2)
                sf += (1 if 2 * ns1 < ns else 0) + 2 * (1 if (4 * ns1 <= ns) and (sf <= 8 * ns1) else 0)
                w16(c + 2, sf)
            else:
                s = self.alloc(0)
                if not s:
                    self.restart()
                    return
                mem[s:s + 6] = mem[c + 2:c + 8]
                w32(c + 4, s)
                fr = mem[s + 1]
                fr = (fr << 1) & 0xFF if fr < MAX_FREQ // 4 - 1 else MAX_FREQ - 4
                mem[s + 1] = fr
                w16(c + 2, fr + self.init_esc + (1 if ns > 3 else 0))
            sf = u16(c + 2)
            cf = 2 * mem[self.found + 1] * (sf + 6)
            sfs = s0 + sf
            if cf < 6 * sfs:
                cf = 1 + (1 if cf > sfs else 0) + (1 if cf >= 4 * sfs else 0)
                w16(c + 2, sf + 3)
            else:
                cf = 4 + (1 if cf >= 9 * sfs else 0) + (1 if cf >= 12 * sfs else 0) + (1 if cf >= 15 * sfs else 0)
                w16(c + 2, sf + cf)
            s = u32(c + 4) + ns1 * 6
            w32(s + 2, successor)
            mem[s] = f_sym
            mem[s + 1] = cf & 0xFF
            w16(c, ns1 + 1)
            c = u32(c + 8)
        self.max_ctx = self.min_ctx = f_succ

    def rescale(self):
        mem, u16 = self.mem, self.u16
        ctx = self.min_ctx
        stats = self.u32(ctx + 4)
        s = self.found
        tmp = bytes(mem[s:s + 6])
        while s != stats:
            mem[s:s + 6] = mem[s - 6:s]
            s -= 6
        mem[s:s + 6] = tmp
        esc = u16(ctx + 2) - mem[s + 1]
        fr = mem[s + 1] + 4
        adder = 1 if self.order_fall != 0 else 0
        fr = ((fr + adder) >> 1) & 0xFF
        mem[s + 1] = fr
        total = fr
        i = u16(ctx) - 1
        while True:
            s += 6
            esc -= mem[s + 1]
            fr = ((mem[s + 1] + adder) >> 1) & 0xFF
            mem[s + 1] = fr
            total += fr
            if fr > mem[s - 5]:
                s1 = s
                tmp = bytes(mem[s1:s1 + 6])
                while True:
                    mem[s1:s1 + 6] = mem[s1 - 6:s1]
                    s1 -= 6
                    if s1 == stats or tmp[1] <= mem[s1 - 5]:
                        break
                mem[s1:s1 + 6] = tmp
            i -= 1
            if i == 0:
                break
        if mem[s + 1] == 0:
            num_stats = u16(ctx)
            i = 0
            while True:
                i += 1
                s -= 6
                if mem[s + 1] != 0:
                    break
            esc += i
            ns = num_stats - i
            self.w16(ctx, ns)
            if ns == 1:
                tmp = bytearray(mem[stats:stats + 6])
                while True:
                    tmp[1] = tmp[1] - (tmp[1] >> 1)
                    esc >>= 1
                    if esc <= 1:
                        break
                self.insert(stats, U2I[((num_stats + 1) >> 1) - 1])
                self.found = ctx + 2
                mem[ctx + 2:ctx + 8] = tmp
                return
            n0, n1 = (num_stats + 1) >> 1, (ns + 1) >> 1
            if n0 != n1:
                self.w32(ctx + 4, self.shrink(stats, n0, n1))
        self.w16(ctx + 2, total + esc - (esc >> 1))
        self.found = self.u32(ctx + 4)

    def make_esc_freq(self, num_masked):
        ctx = self.min_ctx
        ns = self.u16(ctx)
        non_masked = ns - num_masked
        if ns != 256:
            suffix_ns = self.u16(self.u32(ctx + 8))
            see = self.see[NS2INDX[non_masked - 1]][
                (1 if non_masked < ((suffix_ns - ns) & M32) else 0)
                + 2 * (1 if self.u16(ctx + 2) < 11 * ns else 0)
                + 4 * (1 if num_masked > non_masked else 0)
                + self.hi_bits]
            r = see[0] >> see[1]
            see[0] = (see[0] - r) & 0xFFFF
            return see, r + (1 if r == 0 else 0)
        return self.dummy_see, 1

    def next_context(self):
        c = self.u32(self.found + 2)
        if self.order_fall == 0 and c > self.text:
            self.min_ctx = self.max_ctx = c
        else:
            self.update_model()

    # RAR's range decoder
    def init_range(self, br):
        self.br = br
        self.low = 0
        self.range = M32
        code = 0
        for _ in range(4):
            code = ((code << 8) | br.byte()) & M32
        self.code = code
        self.bottom = 0x8000
        if code == M32:
            raise RarDataError("bad PPMd stream")

    def threshold(self, total):
        self.range = self.range // total
        return ((self.code - self.low) & M32) // self.range

    def decode(self, start, size):
        self.low = (self.low + start * self.range) & M32
        self.range = (self.range * size) & M32
        low, rng, code, bottom, br = self.low, self.range, self.code, self.bottom, self.br
        while True:
            if (low ^ ((low + rng) & M32)) >= TOP:
                if rng >= bottom:
                    break
                rng = (-low) & M32 & (bottom - 1)
            code = ((code << 8) | br.byte()) & M32
            rng = (rng << 8) & M32
            low = (low << 8) & M32
        self.low, self.range, self.code = low, rng, code

    def decode_symbol(self) -> int:
        mem, u16, u32 = self.mem, self.u16, self.u32
        ctx = self.min_ctx
        ns = u16(ctx)
        if ns != 1:
            s = u32(ctx + 4)
            summ = u16(ctx + 2)
            count = self.threshold(summ)
            hi = mem[s + 1]
            if count < hi:
                self.decode(0, hi)
                self.found = s
                sym = mem[s]
                # Update1_0
                self.prev_success = 1 if 2 * mem[s + 1] > summ else 0
                self.run_length += self.prev_success
                self.w16(ctx + 2, summ + 4)
                f = mem[s + 1] + 4
                mem[s + 1] = f & 0xFF
                if f > MAX_FREQ:
                    self.rescale()
                self.next_context()
                return sym
            self.prev_success = 0
            for _ in range(ns - 1):
                s += 6
                hi += mem[s + 1]
                if hi > count:
                    self.decode(hi - mem[s + 1], mem[s + 1])
                    self.found = s
                    sym = mem[s]
                    # Update1
                    f = mem[s + 1] + 4
                    mem[s + 1] = f & 0xFF
                    self.w16(ctx + 2, u16(ctx + 2) + 4)
                    if f > mem[s - 5]:
                        mem[s - 6:s + 6] = mem[s:s + 6] + mem[s - 6:s]
                        s -= 6
                        self.found = s
                        if mem[s + 1] > MAX_FREQ:
                            self.rescale()
                    self.next_context()
                    return sym
            if count >= summ:
                return -2
            self.hi_bits = HB2FLAG[mem[self.found]]
            self.decode(hi, summ - hi)
            masked = set()
            for _ in range(ns):
                masked.add(mem[s])
                s -= 6
        else:
            one = ctx + 2
            suffix = u32(ctx + 8)
            self.hi_bits = HB2FLAG[mem[self.found]]
            row = self.bin[mem[one + 1] - 1]
            col = (self.prev_success + NS2BS[u16(suffix) - 1] + self.hi_bits + 2 * HB2FLAG[mem[one]]
                   + ((self.run_length >> 26) & 0x20))
            prob = row[col]
            value = self.threshold(BIN_SCALE)
            if value < prob:
                self.decode(0, prob)
                row[col] = (prob + (1 << 7) - ((prob + (1 << 5)) >> 7)) & 0xFFFF
                self.found = one
                sym = mem[one]
                f = mem[one + 1]
                mem[one + 1] = f + (1 if f < 128 else 0)
                self.prev_success = 1
                self.run_length += 1
                self.next_context()
                return sym
            self.decode(prob, BIN_SCALE - prob)
            prob = (prob - ((prob + (1 << 5)) >> 7)) & 0xFFFF
            row[col] = prob
            self.init_esc = EXP_ESCAPE[prob >> 10]
            masked = {mem[one]}
            self.prev_success = 0
        while True:
            num_masked = u16(self.min_ctx)
            while True:
                self.order_fall += 1
                suffix = u32(self.min_ctx + 8)
                if not suffix:
                    return -1
                self.min_ctx = suffix
                if u16(suffix) != num_masked:
                    break
            ctx = self.min_ctx
            s = u32(ctx + 4)
            ps = []
            hi = 0
            want = u16(ctx) - num_masked
            found = 0
            append = ps.append
            while found != want:
                if mem[s] not in masked:
                    hi += mem[s + 1]
                    append(s)
                    found += 1
                s += 6
            see, freq_sum = self.make_esc_freq(num_masked)
            freq_sum += hi
            count = self.threshold(freq_sum)
            if count < hi:
                acc = 0
                for s in ps:
                    acc += mem[s + 1]
                    if acc > count:
                        break
                self.decode(acc - mem[s + 1], mem[s + 1])
                if see[1] < 7:
                    see[2] = (see[2] - 1) & 0xFF
                    if see[2] == 0:
                        see[0] = (see[0] << 1) & 0xFFFF
                        see[2] = (3 << see[1]) & 0xFF
                        see[1] += 1
                self.found = s
                sym = mem[s]
                # Update2
                self.w16(ctx + 2, u16(ctx + 2) + 4)
                f = mem[s + 1] + 4
                mem[s + 1] = f & 0xFF
                if f > MAX_FREQ:
                    self.rescale()
                self.run_length = self.init_rl
                self.update_model()
                return sym
            if count >= freq_sum:
                return -2
            self.decode(hi, freq_sum - hi)
            see[0] = (see[0] + freq_sum) & 0xFFFF
            for s in ps:
                masked.add(mem[s])
