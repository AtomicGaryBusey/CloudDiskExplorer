"""Makes product.ico (the Windows package's) and installer.png (the window of the macOS installer) from the product's two
drawings: icon.svg here, for 24 pixels and more, and frontend/public/favicon.svg, for less.

Run it after a change of a drawing, on a computer with rsvg-convert (librsvg): python tools/icon/make.py. What it makes is
kept in git, so that building a package needs no such program. The same drawings and rsvg-convert give the same bytes.
"""

from __future__ import annotations

import struct
import subprocess
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
SMALL = HERE.parent.parent / "frontend" / "public" / "favicon.svg"
SIZES = (16, 20, 24, 32, 40, 48, 64, 256)
SHOWN = 128             # points, in the installer's window, drawn with twice as many pixels


def drawn(size: int) -> bytes:
    """A PNG of the icon with nothing in it but the picture."""
    png = subprocess.run(["rsvg-convert", "-w", str(size), "-h", str(size), str(HERE / "icon.svg" if size >= 24 else SMALL)],
                         check=True, stdout=subprocess.PIPE).stdout
    return png[:8] + b"".join(chunk for name, chunk in chunks(png) if name in (b"IHDR", b"IDAT", b"IEND"))


def chunks(png: bytes):
    at = 8
    while at < len(png):
        end = at + 12 + struct.unpack_from(">I", png, at)[0]
        yield png[at + 4:at + 8], png[at:end]
        at = end


def ico(pictures: dict[int, bytes]) -> bytes:
    """An .ico of PNG pictures, which Windows has read since Vista."""
    head, at = struct.pack("<3H", 0, 1, len(pictures)), 6 + 16 * len(pictures)
    for size, png in pictures.items():
        head += struct.pack("<4B2H2I", size % 256, size % 256, 0, 0, 1, 32, len(png), at)
        at += len(png)
    return head + b"".join(pictures.values())


def main() -> None:
    (HERE / "product.ico").write_bytes(ico({size: drawn(size) for size in SIZES}))
    png = drawn(2 * SHOWN)
    density = b"pHYs" + struct.pack(">2IB", 5669, 5669, 1)          # 144 dots an inch: twice as many pixels as points
    density = struct.pack(">I", len(density) - 4) + density + struct.pack(">I", zlib.crc32(density))
    (HERE / "installer.png").write_bytes(png[:33] + density + png[33:])


if __name__ == "__main__":
    main()
