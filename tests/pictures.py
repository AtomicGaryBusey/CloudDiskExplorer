"""Small pictures for the tests, made without an image library (Pillow until 2026-12-22, dropped for an advisory with no
fixed release: a test needs three little files, not a decoder of dozens of formats)."""

import struct
import zlib
from pathlib import Path


def png(width: int, height: int, rgb: bytes) -> bytes:
    """An 8-bit RGB PNG of `rgb` (3 bytes a pixel, rows from the top)."""
    def chunk(kind: bytes, body: bytes) -> bytes:
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))

    row = 3 * width
    lines = b"".join(b"\0" + rgb[y * row:(y + 1) * row] for y in range(height))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(lines)) + chunk(b"IEND", b""))


def bmp(width: int, height: int, rgb: bytes) -> bytes:
    """A 24-bit BMP of `rgb`: rows from the bottom, blue first, each row filled up to 4 bytes."""
    row = 3 * width
    lines = b""
    for y in reversed(range(height)):
        line = bytearray(rgb[y * row:(y + 1) * row])
        line[0::3], line[2::3] = line[2::3], line[0::3]
        lines += bytes(line) + bytes(-row % 4)
    return (struct.pack("<2sIHHI", b"BM", 54 + len(lines), 0, 0, 54)
            + struct.pack("<IiiHHIIiiII", 40, width, height, 1, 24, 0, len(lines), 0, 0, 0, 0) + lines)


def jpeg() -> bytes:
    """A 64x48 JPEG of noise, as Pillow 13.0.0 wrote it (tests/fixtures/noise-64x48.jpg)."""
    return (Path(__file__).parent / "fixtures" / "noise-64x48.jpg").read_bytes()
