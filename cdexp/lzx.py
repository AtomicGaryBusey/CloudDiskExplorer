"""LZX decompression, WIM/WOF variant (32 KiB window), for WOF chunks compressed with `compact /exe:lzx`.

Format as implemented by wimlib (lzx_decompress.c) and used by the WIM format and Windows Overlay
Filter: a bitstream of 16-bit little-endian words read most significant bit first; blocks of type
verbatim (1), aligned offset (2) or uncompressed (3); canonical Huffman codes whose lengths are
sent as deltas against the previous block's lengths through a 20-symbol pre-code; three recent
match offsets; and x86 "E8" call-instruction translation undone with a fixed file size of
12,000,000. Each WOF chunk is decompressed independently.
"""

from __future__ import annotations

import struct

MIN_MATCH = 2
NUM_CHARS = 256
NUM_LEN_HEADERS = 8
NUM_PRIMARY_LENS = 7
NUM_LEN_SYMS = 249
PRECODE_SYMS = 20
ALIGNED_SYMS = 8
OFFSET_ADJUSTMENT = 2           # recent offsets 0..2 occupy the first three offset slots
DEFAULT_BLOCK_SIZE = 32768
WIM_MAGIC_FILESIZE = 12000000
VERBATIM, ALIGNED, UNCOMPRESSED = 1, 2, 3


def _slot_tables(slots: int):
    base, extra = [], []
    value = 0
    for slot in range(slots):
        bits = max(0, slot // 2 - 1) if slot >= 2 else 0
        base.append(value)
        extra.append(bits)
        value += 1 << bits
    return base, extra


NUM_OFFSET_SLOTS = 30           # 32 KiB window
NUM_MAIN_SYMS = NUM_CHARS + NUM_OFFSET_SLOTS * NUM_LEN_HEADERS
SLOT_BASE, SLOT_EXTRA = _slot_tables(NUM_OFFSET_SLOTS)


class LzxError(ValueError):
    pass


class _Bits:
    def __init__(self, data: bytes):
        self.data, self.pos, self.buf, self.count = data, 0, 0, 0

    def _word(self) -> int:
        if self.pos + 2 <= len(self.data):
            w = self.data[self.pos] | (self.data[self.pos + 1] << 8)
        elif self.pos < len(self.data):
            w = self.data[self.pos]
        else:
            w = 0  # past the end: zero bits (the caller checks output length)
        self.pos += 2
        return w

    def ensure(self, n: int) -> None:
        while self.count < n:
            self.buf = (self.buf << 16) | self._word()
            self.count += 16

    def peek(self, n: int) -> int:
        self.ensure(n)
        return (self.buf >> (self.count - n)) & ((1 << n) - 1)

    def skip(self, n: int) -> None:
        self.count -= n
        self.buf &= (1 << self.count) - 1

    def read(self, n: int) -> int:
        if n == 0:
            return 0
        value = self.peek(n)
        self.skip(n)
        return value

    def align(self) -> None:
        # If already aligned, the next 16 bits are padding and are discarded too.
        self.ensure(1)
        self.buf, self.count = 0, 0

    def read_bytes(self, n: int) -> bytes:
        chunk = self.data[self.pos : self.pos + n]
        if len(chunk) != n:
            raise LzxError("truncated uncompressed block")
        self.pos += n
        return chunk


class _Code:
    """Canonical Huffman decoder (codes assigned by length, then symbol)."""

    def __init__(self, lengths: list[int]):
        self.max = max(lengths) if any(lengths) else 0
        self.table = {}
        code = 0
        for length in range(1, self.max + 1):
            for symbol, l in enumerate(lengths):
                if l == length:
                    self.table[(length, code)] = symbol
                    code += 1
            if code > 1 << length:  # more codes of this length than the bits can hold
                raise LzxError("over-subscribed Huffman code")
            code <<= 1
        if self.max == 0:
            self.only = None

    def decode(self, bits: _Bits) -> int:
        if self.max == 0:
            raise LzxError("empty Huffman code used")
        code = 0
        for length in range(1, self.max + 1):
            code = (code << 1) | bits.read(1)
            symbol = self.table.get((length, code))
            if symbol is not None:
                return symbol
        raise LzxError("invalid Huffman code")


def _read_lengths(bits: _Bits, lengths: list[int], start: int, end: int) -> None:
    pre = _Code([bits.read(4) for _ in range(PRECODE_SYMS)])
    i = start
    while i < end:
        sym = pre.decode(bits)
        if sym < 17:
            lengths[i] = (lengths[i] - sym + 17) % 17
            i += 1
        elif sym == 17:
            run = 4 + bits.read(4)
            for _ in range(min(run, end - i)):
                lengths[i] = 0
                i += 1
        elif sym == 18:
            run = 20 + bits.read(5)
            for _ in range(min(run, end - i)):
                lengths[i] = 0
                i += 1
        else:
            run = 4 + bits.read(1)
            value = (lengths[i] - pre.decode(bits) + 17) % 17
            for _ in range(min(run, end - i)):
                lengths[i] = value
                i += 1


def _undo_e8(out: bytearray) -> None:
    size = len(out)
    if size <= 10:
        return
    i = 0
    while i < size - 10:
        if out[i] != 0xE8:
            i += 1
            continue
        absolute = struct.unpack_from("<i", out, i + 1)[0]
        if absolute >= 0:
            if absolute < WIM_MAGIC_FILESIZE:
                struct.pack_into("<i", out, i + 1, absolute - i)
        elif absolute >= -i:
            struct.pack_into("<i", out, i + 1, absolute + WIM_MAGIC_FILESIZE)
        i += 5


def decompress(data: bytes, size: int) -> bytes:
    """Decompress one WOF/WIM LZX chunk into exactly `size` bytes."""
    bits = _Bits(data)
    out = bytearray()
    main_lengths = [0] * NUM_MAIN_SYMS
    len_lengths = [0] * NUM_LEN_SYMS
    recent = [1, 1, 1]
    while len(out) < size:
        block_type = bits.read(3)
        block_size = DEFAULT_BLOCK_SIZE if bits.read(1) else bits.read(16)
        block_end = min(size, len(out) + block_size)
        if block_type == UNCOMPRESSED:
            bits.align()
            recent = list(struct.unpack("<III", bits.read_bytes(12)))
            out += bits.read_bytes(block_end - len(out))
            if block_size & 1:
                bits.pos += 1
            continue
        if block_type not in (VERBATIM, ALIGNED):
            raise LzxError(f"invalid block type {block_type}")
        aligned = _Code([bits.read(3) for _ in range(ALIGNED_SYMS)]) if block_type == ALIGNED else None
        _read_lengths(bits, main_lengths, 0, NUM_CHARS)
        _read_lengths(bits, main_lengths, NUM_CHARS, NUM_MAIN_SYMS)
        _read_lengths(bits, len_lengths, 0, NUM_LEN_SYMS)
        main = _Code(main_lengths)
        lengths = _Code(len_lengths) if any(len_lengths) else None
        while len(out) < block_end:
            sym = main.decode(bits)
            if sym < NUM_CHARS:
                out.append(sym)
                continue
            sym -= NUM_CHARS
            slot, header = divmod(sym, NUM_LEN_HEADERS)
            length = header + MIN_MATCH
            if header == NUM_PRIMARY_LENS:
                if lengths is None:
                    raise LzxError("length symbol without a length code")
                length += lengths.decode(bits)
            if slot < 3:
                offset = recent[slot]
                recent[slot] = recent[0]
                recent[0] = offset
            else:
                extra = SLOT_EXTRA[slot]
                if aligned is not None and extra >= 3:
                    adjusted = SLOT_BASE[slot] + (bits.read(extra - 3) << 3) + aligned.decode(bits)
                else:
                    adjusted = SLOT_BASE[slot] + bits.read(extra)
                offset = adjusted - OFFSET_ADJUSTMENT
                recent = [offset, recent[0], recent[1]]
            if offset <= 0 or offset > len(out):
                raise LzxError("match offset outside the output")
            if len(out) + length > block_end:
                # a match never crosses its block's end (wimlib refuses one): past it, every later block began that
                # much late (the engineering review's D-516)
                raise LzxError("a match runs past its block's end")
            start = len(out) - offset
            for i in range(length):
                out.append(out[start + i])
    del out[size:]
    _undo_e8(out)
    return bytes(out)
