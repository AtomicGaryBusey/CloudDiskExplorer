"""Windows Overlay Filter (WOF) compressed files: `compact /exe:...` and CompactOS.

A WOF-compressed file has an IO_REPARSE_TAG_WOF reparse point, an empty sparse main $DATA stream,
and its compressed contents in the named stream `WofCompressedData`. Reading the main stream as
usual returns zeros, silently. This module reads the real contents.

Layout of WofCompressedData (as documented by wimlib and ntfs-3g's system-compression plugin):
the file is split into chunks of a fixed uncompressed size (4, 8 or 16 KiB for XPRESS, 32 KiB for
LZX). The stream starts with a table of N - 1 chunk offsets (4 bytes each, or 8 bytes if the file
is 4 GiB or larger), measured from the end of the table; the first chunk starts right after it. A
chunk whose stored size equals its uncompressed size is stored uncompressed.

The reparse data is WOF_EXTERNAL_INFO {Version, Provider} followed, for the file provider (2), by
FILE_PROVIDER_EXTERNAL_INFO_V1 {Version, Algorithm}.
"""

from __future__ import annotations

import io
import struct

from . import seeking

IO_REPARSE_TAG_WOF = 0x80000017
WOF_PROVIDER_FILE = 2
ALGORITHMS = {0: ("xpress", 4096), 1: ("lzx", 32768), 2: ("xpress", 8192), 3: ("xpress", 16384)}
STREAM = "WofCompressedData"


class WofError(Exception):
    pass


def algorithm_of(reparse_value: bytes) -> tuple[str, int]:
    """(algorithm name, chunk size) from a $REPARSE_POINT value with tag IO_REPARSE_TAG_WOF."""
    if len(reparse_value) < 8 + 16:
        raise WofError("WOF reparse data too short")
    tag, _length = struct.unpack_from("<IH", reparse_value, 0)
    if tag != IO_REPARSE_TAG_WOF:
        raise WofError(f"not a WOF reparse point (tag {tag:#x})")
    _version, provider, _fversion, algorithm = struct.unpack_from("<IIII", reparse_value, 8)
    if provider != WOF_PROVIDER_FILE:
        raise WofError(f"WOF provider {provider} is not supported (only individual-file compression, provider 2)")
    if algorithm not in ALGORITHMS:
        raise WofError(f"unknown WOF compression algorithm {algorithm}")
    return ALGORITHMS[algorithm]


def _decompressor(name: str):
    if name == "xpress":
        from . import xpress

        return xpress.decompress
    if name == "lzx":
        from . import lzx

        return lzx.decompress
    if name == "lzms":                  # of a WIM only (archive/wim.py)
        from . import lzms

        return lzms.decompress
    raise WofError(f"no decompressor for {name}")


class WofStream(io.RawIOBase):
    """Read-only, seekable view of a WOF-compressed file's real contents."""

    TABLE_WINDOW = 1 << 16  # chunk-table entries read at a time

    def __init__(self, compressed: io.RawIOBase, size: int, algorithm: str, chunk_size: int):
        self.compressed, self.size, self.chunk_size = compressed, size, chunk_size
        self.decompress = _decompressor(algorithm)
        self.chunks = (size + chunk_size - 1) // chunk_size
        self.entry = 8 if size >= 1 << 32 else 4
        # The table is read a window at a time, as chunks are needed: its length follows the file's
        # declared size, so reading it whole could allocate gigabytes for a sparse or crafted stream.
        self.base = self.entry * max(self.chunks - 1, 0)
        compressed.seek(0, io.SEEK_END)
        end = compressed.tell()
        if end < self.base:
            raise WofError("WofCompressedData is shorter than its chunk table")
        self.total = end - self.base
        self._window: tuple[int, tuple] | None = None
        self._pos = 0
        self._cache: tuple[int, bytes] | None = None

    def _offset(self, index: int) -> int:
        """Where chunk `index` starts, measured from the end of the table."""
        if index == 0:
            return 0
        if index >= self.chunks:
            return self.total
        slot = index - 1
        first = slot - slot % self.TABLE_WINDOW
        if self._window is None or self._window[0] != first:
            count = min(self.TABLE_WINDOW, self.chunks - 1 - first)
            self.compressed.seek(first * self.entry)
            raw = self.compressed.read(count * self.entry)
            if len(raw) != count * self.entry:
                raise WofError("WofCompressedData is shorter than its chunk table")
            self._window = (first, struct.unpack(f"<{count}{'Q' if self.entry == 8 else 'I'}", raw))
        return self._window[1][slot - first]

    def _bounds(self, index: int) -> tuple[int, int]:
        start, end = self._offset(index), self._offset(index + 1)
        if end > self.total:
            raise WofError("WofCompressedData is truncated (chunk offsets point past its end)")
        if end < start:
            raise WofError("WofCompressedData chunk table is not increasing")
        # A chunk that would not compress is stored raw, so no valid chunk is larger than the chunk size.
        if end - start > self.chunk_size:
            raise WofError(f"chunk {index} is {end - start} bytes, larger than the {self.chunk_size}-byte chunk size")
        return start, end

    def _chunk(self, index: int) -> bytes:
        if self._cache and self._cache[0] == index:
            return self._cache[1]
        start, end = self._bounds(index)
        expected = min(self.chunk_size, self.size - index * self.chunk_size)
        self.compressed.seek(self.base + start)
        raw = self.compressed.read(end - start)
        try:
            data = raw if len(raw) == expected else self.decompress(raw, expected)
        except (ValueError, IndexError, struct.error) as exc:  # corrupt data must never escape as a crash
            raise WofError(f"chunk {index}: {exc}") from None
        if len(data) != expected:
            raise WofError(f"chunk {index} decompressed to {len(data)} bytes, expected {expected}")
        self._cache = (index, data)
        return data

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self._pos

    def seek(self, offset, whence=io.SEEK_SET):
        self._pos = seeking.position(self._pos, self.size, offset, whence)
        return self._pos

    def read(self, n=-1):
        if n is None or n < 0:
            n = self.size - self._pos
        n = max(0, min(n, self.size - self._pos))
        out = bytearray()
        while n:
            index, offset = divmod(self._pos, self.chunk_size)
            piece = self._chunk(index)[offset : offset + n]
            if not piece:
                break
            out += piece
            self._pos += len(piece)
            n -= len(piece)
        return bytes(out)

    def readinto(self, buffer):
        data = self.read(len(buffer))
        buffer[: len(data)] = data
        return len(data)
