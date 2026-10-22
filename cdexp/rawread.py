"""Raw bytes of a disk or a volume at a byte offset, read-only (`cdexp read`, the GUI's raw and bytes routes).

A disk is read as the disk the image describes (a VHD's or E01's contents, not the container file); a volume from
its first byte, decrypted when it is unlocked. Nothing here writes: the bytes go to stdout or an HTTP response.
"""

from __future__ import annotations

CHUNK = 1 << 20
HEX_WIDTH = 16


def parse_number(text, what: str) -> int:
    """A byte offset or length: decimal, or hex with 0x. Never negative."""
    text = str(text).strip()
    try:
        if len(text) > 40:      # 20 digits hold any offset; a 1 MiB "number" is not one
            raise ValueError
        value = int(text, 16) if text.lower().startswith("0x") else int(text)
    except ValueError:
        raise ValueError(f"{what} must be a number of bytes (decimal, or hex with 0x): {str(text)[:40]!r}") from None
    if value < 0:
        raise ValueError(f"{what} cannot be negative")
    return value


def chunks(fh, size: int, offset: int, length: int):
    """The bytes from `offset` for `length` bytes, at most up to `size`, in pieces of at most CHUNK bytes. A stream
    that ends early (an unlocked volume is shorter than its partition by the header) ends the read there."""
    end = min(offset + length, size)
    position = offset
    while position < end:
        fh.seek(position)
        data = fh.read(min(CHUNK, end - position))
        if not data:
            return
        yield data
        position += len(data)


def hex_lines(data: bytes, base: int):
    """`hexdump -C` lines: the offset (of the disk or volume), 16 bytes in two groups of 8, and the printable ASCII
    characters (everything else as '.', so no byte from the evidence reaches a terminal as a control character)."""
    for at in range(0, len(data), HEX_WIDTH):
        row = data[at:at + HEX_WIDTH]
        cells = [f"{b:02x}" for b in row] + ["  "] * (HEX_WIDTH - len(row))
        text = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in row)
        yield f"{base + at:012x}  {' '.join(cells[:8])}  {' '.join(cells[8:])}  |{text}|"


def stream_hex(pieces, base: int):
    """hex_lines over a stream of pieces, keeping lines whole across piece boundaries."""
    carry = b""
    position = base
    for data in pieces:
        data = carry + data
        whole = len(data) - len(data) % HEX_WIDTH
        yield from hex_lines(data[:whole], position)
        position += whole
        carry = data[whole:]
    if carry:
        yield from hex_lines(carry, position)


def how_to_read(length="LENGTH", offset="OFFSET") -> str:
    """How any client reads a volume's raw bytes, for notes that point there: the GUI API's route and the command."""
    return (f"the GUI API's GET /api/disks/DISK/bytes?volume=LABEL&offset={offset}&length={length} (64 KiB at a "
            f"time), or `cdexp read -v LABEL {offset} {length}`")
