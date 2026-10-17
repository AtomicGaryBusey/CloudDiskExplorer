"""XPRESS Huffman (MS-XCA 2.2) and plain LZ77 (MS-XCA 2.4) decompression driven by the expected output size.

Reported upstream as fox-it/dissect.util#144.

dissect.util's decoder stops when its input position reaches the end, but its bit reader has
already buffered the last bytes, so the final symbols of a stream can be lost (a WOF chunk came out
4,095 bytes instead of 4,096). Here decoding stops when the requested number of bytes has been
produced, as the format intends. Decoding uses a 15-bit lookup table instead of a bit-by-bit tree.
"""

from __future__ import annotations

import struct


def _table(lengths: bytes):
    """Canonical Huffman table: index by the next 15 bits -> (symbol, code length)."""
    code_lengths = []
    for byte in lengths:
        code_lengths.append(byte & 0x0F)
        code_lengths.append(byte >> 4)
    table = [None] * (1 << 15)
    code = 0
    for length in range(1, 16):
        for symbol in range(512):
            if code_lengths[symbol] != length:
                continue
            first = code << (15 - length)
            if first + (1 << (15 - length)) > len(table):
                raise ValueError("XPRESS Huffman: over-subscribed code lengths")
            entry = (symbol, length)
            for i in range(first, first + (1 << (15 - length))):
                table[i] = entry
            code += 1
        code <<= 1
    return table


def decompress(data: bytes, size: int) -> bytes:
    """Decompress `data` into exactly `size` bytes (raises ValueError on corrupt input)."""
    out = bytearray()
    pos = 0
    n = len(data)

    def u16(at: int) -> int:
        return struct.unpack_from("<H", data, at)[0] if at + 2 <= n else (data[at] if at < n else 0)

    while len(out) < size:
        if pos + 256 > n:
            raise ValueError("XPRESS Huffman: truncated block header")
        table = _table(data[pos : pos + 256])
        pos += 256
        bits = (u16(pos) << 16) | u16(pos + 2)
        count = 32
        pos += 4
        block_end = min(size, len(out) + 65536)
        while len(out) < block_end:
            entry = table[bits >> 17]
            if entry is None:
                raise ValueError("XPRESS Huffman: invalid code")
            symbol, length = entry
            bits = (bits << length) & 0xFFFFFFFF
            count -= length
            if count < 16:
                bits |= u16(pos) << (16 - count)
                pos += 2
                count += 16
            if symbol < 256:
                out.append(symbol)
                continue
            symbol -= 256
            match_length = symbol & 0x0F
            offset_bits = symbol >> 4
            if match_length == 15:
                if pos >= n:
                    raise ValueError("XPRESS Huffman: truncated length")
                match_length = data[pos] + 15
                pos += 1
                if match_length == 270:
                    match_length = u16(pos)
                    pos += 2
            match_length += 3
            offset = (1 << offset_bits) + ((bits >> (32 - offset_bits)) if offset_bits else 0)
            bits = (bits << offset_bits) & 0xFFFFFFFF
            count -= offset_bits
            if count < 16:
                bits |= u16(pos) << (16 - count)
                pos += 2
                count += 16
            if offset > len(out):
                raise ValueError("XPRESS Huffman: match before start of output")
            start = len(out) - offset
            for i in range(match_length):
                out.append(out[start + i])
        # Each 64 KiB block starts on a fresh table; the bit reader restarts at the current input.
    return bytes(out[:size])


def decompress_plain(data: bytes, size: int) -> bytes:
    """Plain LZ77 (MS-XCA 2.4, COMPRESSION_FORMAT_XPRESS) into exactly `size` bytes; ValueError on corrupt input.

    32-bit flag words say, from the high bit down, whether each item is a literal byte or a match: 16 bits of
    offset and length, with longer lengths in a shared nibble, then a byte, a 16-bit and a 32-bit word."""
    out = bytearray()
    n = len(data)
    pos = flags = flag_count = 0
    half = -1  # where the nibble shared by two matches is, while its second half is unused
    while len(out) < size:
        if flag_count == 0:
            if pos + 4 > n:
                raise ValueError("XPRESS: truncated flags")
            flags = struct.unpack_from("<I", data, pos)[0]
            pos += 4
            flag_count = 32
        flag_count -= 1
        if not flags >> flag_count & 1:
            if pos >= n:
                raise ValueError("XPRESS: truncated literal")
            out.append(data[pos])
            pos += 1
            continue
        if pos + 2 > n:
            raise ValueError("XPRESS: truncated match")
        match = struct.unpack_from("<H", data, pos)[0]
        pos += 2
        length, offset = match & 7, (match >> 3) + 1
        if length == 7:
            if half < 0:
                if pos >= n:
                    raise ValueError("XPRESS: truncated length")
                length, half = data[pos] & 15, pos
                pos += 1
            else:
                length, half = data[half] >> 4, -1
            if length == 15:
                if pos >= n:
                    raise ValueError("XPRESS: truncated length")
                length = data[pos]
                pos += 1
                if length == 255:
                    if pos + 2 > n:
                        raise ValueError("XPRESS: truncated length")
                    length = struct.unpack_from("<H", data, pos)[0]
                    pos += 2
                    if length == 0:
                        if pos + 4 > n:
                            raise ValueError("XPRESS: truncated length")
                        length = struct.unpack_from("<I", data, pos)[0]
                        pos += 4
                    if length < 22:
                        raise ValueError("XPRESS: invalid length")
                    length -= 22
                length += 15
            length += 7
        length += 3
        if offset > len(out):
            raise ValueError("XPRESS: match before start of output")
        length = min(length, size - len(out))
        start = len(out) - offset
        if offset >= length:
            out += out[start:start + length]
        else:
            for i in range(length):
                out.append(out[start + i])
    return bytes(out)
