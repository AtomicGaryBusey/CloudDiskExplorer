"""Compressed RTF, as Outlook keeps a message's RTF body (PR_RTF_COMPRESSED; [MS-OXRTFCP], Microsoft's published
format): a 16-byte header (compressed size, raw size, the compression type and a CRC), then either the RTF as it is
("MELA") or LZFu-compressed ("LZFu"): runs of eight items, each run led by a control byte whose bits, lowest first,
say whether an item is a literal byte (0) or a two-byte reference (1) into a 4,096-byte ring dictionary that starts
filled with a fixed RTF prefix. A reference holds a 12-bit offset and a 4-bit length (plus 2); the reference whose
offset is the dictionary's write position ends the stream. The CRC is the standard CRC-32 table's, from 0 and not
inverted, over the bytes after the header.

Written from the specification; used for the bodies of PST messages cdexp carves from unused space (pstcarve), which
libpff does not decompress for it (the TODO's "compressed RTF bodies", 2026-12-12)."""

from __future__ import annotations

import struct

PREFIX = (b"{\\rtf1\\ansi\\mac\\deff0\\deftab720{\\fonttbl;}{\\f0\\fnil \\froman \\fswiss \\fmodern \\fscript "
          b"\\fdecor MS Sans SerifSymbolArialTimes New RomanCourier{\\colortbl\\red0\\green0\\blue0\r\n\\par "
          b"\\pard\\plain\\f0\\fs20\\b\\i\\u\\tab\\tx")
LZFU, MELA = 0x75465A4C, 0x414C454D
RING = 4096
MAX_RAW = 64 << 20              # bytes of RTF a compressed body may claim (a mail body is far smaller)


class RtfError(ValueError):
    pass


def _crc_table() -> list[int]:
    table = []
    for n in range(256):
        c = n
        for _ in range(8):
            c = (0xEDB88320 ^ (c >> 1)) if c & 1 else c >> 1
        table.append(c)
    return table


_TABLE = _crc_table()


def crc(data: bytes) -> int:
    value = 0
    for b in data:
        value = _TABLE[(value ^ b) & 0xFF] ^ (value >> 8)
    return value


def decompress(blob: bytes) -> bytes:
    """The RTF of a compressed RTF property; RtfError when it is not one, its CRC does not hold, or it runs short."""
    if len(blob) < 16:
        raise RtfError("compressed RTF shorter than its 16-byte header")
    comp_size, raw_size, kind, check = struct.unpack_from("<IIII", blob)
    if raw_size > MAX_RAW:
        raise RtfError(f"compressed RTF claims {raw_size} bytes of RTF")
    body = blob[16:4 + comp_size] if comp_size >= 12 else b""
    if kind == MELA:
        return body[:raw_size]
    if kind != LZFU:
        raise RtfError(f"compressed RTF of an unknown type (0x{kind:08x})")
    if crc(body) != check:
        raise RtfError("compressed RTF whose CRC does not hold")
    ring = bytearray(RING)
    ring[:len(PREFIX)] = PREFIX
    write = len(PREFIX)
    out = bytearray()
    at = 0
    while at < len(body):
        control = body[at]
        at += 1
        for bit in range(8):
            if at >= len(body):
                break
            if control >> bit & 1:
                if at + 2 > len(body):
                    raise RtfError("compressed RTF cut inside a reference")
                word = body[at] << 8 | body[at + 1]
                at += 2
                offset, length = word >> 4, (word & 0xF) + 2
                if offset == write:
                    return bytes(out[:raw_size])
                for i in range(length):
                    b = ring[(offset + i) % RING]
                    out.append(b)
                    ring[write] = b
                    write = (write + 1) % RING
            else:
                b = body[at]
                at += 1
                out.append(b)
                ring[write] = b
                write = (write + 1) % RING
            if len(out) > MAX_RAW:
                raise RtfError(f"compressed RTF decompresses past {MAX_RAW} bytes")
    return bytes(out[:raw_size])
