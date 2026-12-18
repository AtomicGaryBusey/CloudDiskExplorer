"""APFS compressed files decoded with Apple's lzfse library (the `lzfse` package) instead of dissect.util's pure Python.

macOS compresses files with decmpfs: 64 KiB chunks in a resource fork (or one chunk in an attribute), each LZVN, LZFSE,
zlib or stored. A macOS 27 system volume holds 15.8 GiB of LZVN in 129,207 files; dissect.util decodes LZVN at about
10 MB/s, Apple's library at about 1 GB/s.

The library takes whole LZFSE streams, which is what an LZFSE chunk is. An LZVN chunk is a raw LZVN stream, which the
library reads only inside an LZVN block (`bvxn`: the decompressed size, the payload size, the payload, then `bvx$`),
and it insists that the payload ends exactly at LZVN's end-of-stream opcode (0x06 and seven zeros). macOS's chunks can
carry bytes after that opcode (469 in /usr/lib/dyld's first chunk), so the end is found by trying each place those
eight bytes occur, from the last: a cut inside the data runs out of input, a cut past the real end leaves input over,
and only the real end decodes to exactly the chunk's size. A chunk that fits none is decoded by dissect.util, as before.

The library never writes more than the size given: an LZVN block's is the chunk's own (64 KiB, or the file's last
part), and an LZFSE chunk whose blocks declare any other size is left to dissect.util too.
"""

from __future__ import annotations

import struct

CHUNK = 65536
EOS = b"\x06" + bytes(7)
MAX_TRIES = 64        # end-of-stream candidates tried in one chunk (seen: the real one 9th from the last)

_patched = False


def _lzfse():
    try:
        import lzfse

        return lzfse
    except ImportError:
        return None


def lzvn(chunk: bytes, size: int) -> bytes | None:
    """An LZVN chunk decoded by Apple's library to exactly `size` bytes, or None when it cannot be."""
    lib = _lzfse()
    if lib is None:
        return None
    end = len(chunk)
    for _ in range(MAX_TRIES):
        at = chunk.rfind(EOS, 0, end)
        if at < 0:
            return None
        payload = chunk[:at + len(EOS)]
        try:
            out = lib.decompress(b"bvxn" + struct.pack("<II", size, len(payload)) + payload + b"bvx$")
        except lib.error:
            out = None
        if out is not None and len(out) == size:
            return out
        end = at + len(EOS) - 1   # the next candidate starts before this one ends
    return None


def lzfse(chunk: bytes, size: int) -> bytes | None:
    """An LZFSE chunk decoded by Apple's library, when its blocks declare exactly `size` bytes; else None."""
    lib = _lzfse()
    if lib is None:
        return None
    from .udif import UdifError, _lzfse_raw_size

    try:
        if _lzfse_raw_size(chunk) != size:
            return None
        out = lib.decompress(chunk)
    except (UdifError, struct.error, lib.error):
        return None
    return out if len(out) == size else None


def patch() -> None:
    """dissect.apfs's DecmpfsStream decodes LZVN and LZFSE chunks with Apple's library where it can."""
    global _patched
    if _patched:
        return
    library = _lzfse() is not None
    if not library:
        # No library (Windows on Arm has no wheel): dissect.util's Python decoder then reads LZFSE files, and it
        # refuses a match that reaches into an earlier block of a stream. cdexp's stream loop is given in its place
        # (lzfsepy.py: the same tables, one output buffer).
        from dissect.util.compression import lzfse as py_lzfse

        from . import lzfsepy

        # dissect.apfs gives the decoder a chunk and no size: lzfsepy holds each block to its header and the whole
        # to DEFAULT_LIMIT (64 MiB; a file kept whole in its attribute may be larger than a 64 KiB chunk)
        py_lzfse.decompress = lzfsepy.decompress
    # _read is replaced with or without the library: the inline fix below is needed by every algorithm (the
    # engineering review's verdict on D-514: returning here left it unfixed where there is no library)
    from dissect.apfs import stream
    from dissect.apfs.c_apfs import c_apfs
    from dissect.util.compression import lzfse as py_lzfse, lzvn as py_lzvn

    lzvn_kinds = (c_apfs.DECMPFS_LZVN_ATTR, c_apfs.DECMPFS_LZVN_RSRC)
    lzfse_kinds = (c_apfs.DECMPFS_LZFSE_ATTR, c_apfs.DECMPFS_LZFSE_RSRC)
    # dissect.apfs's own _read, even where this ran before: a second patch() (a test resetting _patched) wrapped the
    # patched one, and an inline file then read empty (the Mac's whole CI run at 98245149, test order)
    original = getattr(stream.DecmpfsStream._read, "_cdexp_original", stream.DecmpfsStream._read)

    def _read(self, offset: int, length: int) -> bytes:
        algorithm = self._header.algorithm
        ours = library and (algorithm in lzvn_kinds or algorithm in lzfse_kinds)
        total = self._header.uncompressed_size

        def decoded(chunk: bytes, size: int) -> bytes:
            if algorithm in lzvn_kinds:
                data = chunk[1:] if chunk[0] == 0x06 else lzvn(chunk, size)
                return data if data is not None else py_lzvn.decompress(chunk)
            data = chunk[1:] if chunk[0] == 0xFF else lzfse(chunk, size)
            return data if data is not None else py_lzfse.decompress(chunk)

        if self._fork is None:
            # inline: one compressed whole in the attribute, decompressed once and read from where asked (each
            # block's turn appended the whole of it from its start: the engineering review's D-514, a read past the
            # first 64 KiB of an inline file over that size gave its first bytes again)
            if not self._data:
                raise stream.Error("empty compressed data")
            whole = getattr(self, "_cdexp_inline", None)
            if whole is None:
                # dissect.apfs decodes the whole attribute at each block's turn: one turn (a length of 1) gives it
                # once, for zlib, plain and LZBITMAP too
                whole = self._cdexp_inline = decoded(self._data, total) if ours else original(self, 0, 1)
            return whole[offset:offset + length]
        if not ours:
            return original(self, offset, length)
        result = []
        block = offset // self.align
        while length > 0:
            entry_offset, entry_length = self._entries[block]
            self._fork.seek(entry_offset)
            chunk = self._fork.read(entry_length)
            size = min(self.align, total - block * self.align)
            if not chunk:
                raise stream.Error(f"empty compressed chunk {block}")
            result.append(decoded(chunk, size))
            offset += self.align
            length -= min(self.align, length)
            block += 1
        return b"".join(result)

    _read._cdexp_original = original    # dissect.apfs's own, for a test to patch again from
    stream.DecmpfsStream._read = _read
    _patched = True
