"""Workarounds for two dissect.ntfs bugs: attributes near the end of an MFT record are dropped, and the last part of some
compressed files is given as it lies on the disk.

Reported upstream as fox-it/dissect.ntfs#60.

`AttributeHeader` always reads 72 bytes (the size of a non-resident attribute header), even for a
resident attribute whose header is 24 bytes. When an attribute starts in the last 72 bytes of a
record, that read hits the end of the record and raises EOFError, which `MftRecord.attributes`
treats as "no more attributes": the attribute silently disappears. Found on a file with 1,101 hard
links whose resident $DATA sat at offset 960 of a 1,024-byte record; dissect reported the file as
having no data.

`patch()` pads the header read with zeros when fewer than 72 bytes remain, the attribute is resident and its 24
bytes are all there: fields beyond them are never used for a resident attribute. A non-resident header cut short
still ends the list, as in dissect (until 2026-10-25 it was padded too, so its run list and sizes read as zeros);
the fix offered upstream does the same.

NTFS compresses a file in units of 16 clusters: one that takes fewer on the disk (clusters, then a hole) is compressed. dissect's
CompressedRunlistStream takes the last unit for one that is not where the clusters hold as many bytes as the file still has: a
file of 4,096 bytes in one cluster, or of 69,632 whose last 4,096 are, was given in its compressed form, with nothing said
(found 2026-12-28 on volumes that ntfs-3g wrote; Windows 11 writes the same, tests/fixtures/ntfs-compressed.vhd.xz). `unit` reads
each by the hole. Clusters of that length that hold no compressed data at all are still given as they are.
"""

from __future__ import annotations

import io
import struct

_patched = False

RESIDENT_HEADER_SIZE = 24   # the common header and its Resident form


CHUNK = 4096                # bytes that each LZNT1 chunk of a unit stands for
MAX_UNIT = 4                # a unit is 2 ** 4 clusters on every NTFS volume


class DamagedUnit(OSError):
    pass


def _chunk(body: bytes) -> bytes:
    """An LZNT1 chunk's bytes, at most CHUNK. dissect's decoder gives others for a copy from before the chunk's start, and
    has no end; here each is damage (LookupError or ValueError)."""
    out, at = bytearray(), 0
    while at < len(body):
        flags = body[at]
        at += 1
        for bit in range(8):
            if at >= len(body):
                break
            if not flags >> bit & 1:
                out.append(body[at])
                at += 1
                continue
            token = body[at] | body[at + 1] << 8
            at += 2
            length_bits = 12 - max(0, (len(out) - 1).bit_length() - 4)
            back, length = (token >> length_bits) + 1, (token & (1 << length_bits) - 1) + 3
            if back > len(out):
                raise ValueError("a copy from before the chunk's start")
            if back >= length:
                out += out[len(out) - back:len(out) - back + length]
            else:
                out += (out[-back:] * (length // back + 1))[:length]
    if len(out) > CHUNK:
        raise ValueError("over 4 KiB")
    return bytes(out)


def unit(raw: bytes, size: int) -> bytes:
    """The `size` bytes of a compressed unit from its clusters. A chunk that gives fewer than its 4 KiB, and a unit with
    fewer chunks, go on in zeros."""
    out, at = bytearray(), 0
    while at + 2 <= len(raw) and len(out) < size:
        head, = struct.unpack_from("<H", raw, at)
        if not head:
            break
        end = at + 3 + (head & 0xFFF)
        if head & 0x7000 != 0x3000 or end > len(raw):
            raise DamagedUnit(f"a compressed unit is damaged: its chunk {len(out) // CHUNK} does not begin as one, or goes on past it")
        try:
            chunk = _chunk(raw[at + 2:end]) if head & 0x8000 else raw[at + 2:end]
        except (ValueError, LookupError):
            raise DamagedUnit(f"a compressed unit is damaged: its chunk {len(out) // CHUNK} does not decompress") from None
        out += chunk.ljust(CHUNK, b"\0")
        at = end
    return bytes(out[:size]).ljust(size, b"\0")


def _read_units(self, offset: int, length: int) -> bytes:
    """CompressedRunlistStream._read: whole units, from the start of one."""
    if self.compression_unit > MAX_UNIT:
        raise DamagedUnit(f"compressed in units of 2 ** {self.compression_unit} clusters, which NTFS does not have")
    size, out = self.compression_unit_size, []
    for number in range(offset // size, -(-(offset + length) // size)):
        if number >= len(self._cu_blocks):
            raise DamagedUnit("the file's runs end before its size")
        raw, hole = bytearray(), False
        for lcn, count in self._cu_blocks[number]:
            if lcn is None:
                hole = True
                continue
            self._fh.seek(lcn * self.block_size)
            raw += self._fh.read(count * self.block_size)
        if hole and raw:
            try:
                raw = unit(bytes(raw), size)
            except DamagedUnit:
                if len(raw) != self.size - number * size:
                    raise
        out.append(bytes(raw).ljust(size, b"\0"))
    return b"".join(out)


def patch() -> None:
    global _patched
    if _patched:
        return
    from .names import patch_wchar

    patch_wchar()  # names with lone UTF-16 surrogates (names.py)
    from dissect.ntfs import attr, stream
    from dissect.ntfs.c_ntfs import c_ntfs

    size = len(c_ntfs._ATTRIBUTE_RECORD_HEADER)

    def __init__(self, fh, offset: int, record=None):
        self.fh = fh
        self.offset = offset
        self.record = record
        fh.seek(offset)
        raw = fh.read(size)
        if len(raw) < size and len(raw) >= RESIDENT_HEADER_SIZE and raw[8] == 0:   # resident (FormCode 0)
            raw = raw.ljust(size, b"\x00")
        self.header = c_ntfs._ATTRIBUTE_RECORD_HEADER(io.BytesIO(raw))   # EOFError when cut short otherwise

    attr.AttributeHeader.__init__ = __init__
    stream.CompressedRunlistStream._read = _read_units
    _patched = True
