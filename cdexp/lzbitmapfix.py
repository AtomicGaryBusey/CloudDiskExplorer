"""Workaround for two dissect.util LZBITMAP decoder bugs, which APFS files compressed with LZBITMAP (decmpfs types 13 and
14) go through in dissect.apfs.

- A chunk whose last token has no nibble after it raised a bare StopIteration (`next(tokens)` with no default): the
  file could not be read, and the error named nothing. First seen on a Siri voice asset macOS 27 wrote.
- A repeated token went on being output after the chunk was complete: the data came out too long, with no error.
- Hardened here after cdexp's commit security review: a compressed chunk smaller than its own header and token map
  read that header again forever (dissect.util has the same loop); one cut short, or whose tokens end before its
  size, raised nothing and gave part of the chunk; and a match distance of 0 read the output's first byte (the
  security review of the upstream fix). A distance of 1 to 7 is refused too: it reaches into the 8-byte group being
  written, and Apple's encoder wrote none in about 3 million distances.

Version 12 ("ZBM\x0c", which macOS 27's logd writes in unified log chunksets; libcompression decodes it, its encoder
writes 9) differs in one thing: nibble 0xF is a 16th token of the map (the 17-byte map holds 13 entries of 10 bits),
not a repeat count, so every token is one group of 8. Worked out against libcompression, which decodes every chunkset
of a macOS 27.0.1 VM's logs the same.

Checked against macOS's own libcompression (COMPRESSION_LZBITMAP) on 3,000 streams its encoder wrote: dissect.util's
decoder raised on 223 and decoded 133 wrong; this one decodes all of them. Reported upstream with a fix staged
(docs/upstream/issue-drafts/dissect.util-lzbitmap-chunk-end.md). `patch()` replaces
`dissect.util.compression.lzbitmap.decompress`, which dissect.apfs calls through the module. The decoder is
dissect.util's (AGPL-3.0, Fox-IT) with the two fixes.
"""

from __future__ import annotations

import io
import itertools
import struct
from typing import BinaryIO

_H = struct.Struct("<H")
_patched = False


def decompress(src: bytes | BinaryIO, max_size: int | None = None, into: bytearray | None = None,
               whole: list | None = None) -> bytes:
    """LZBITMAP decompress from a file-like object or bytes.

    Decompresses until EOF or EOS of the input data.

    Args:
        src: File-like object or bytes to decompress.
        max_size: The most the output may hold: a chunk that would take it past is refused before it is decoded.
        into: Where the output is put, for a caller who wants what comes before the damage.
        whole: Its last item is kept at the length of the output up to the last whole chunk.

    Returns:
        The decompressed data.
    """
    if not hasattr(src, "read"):
        src = io.BytesIO(src)

    magic = src.read(4)
    if magic not in (b"ZBM\x09", b"ZBM\x0c"):
        raise ValueError("Not a valid LZBITMAP stream")
    # Version 12 (macOS 27's unified logs): 0xF is a 16th token, not a repeat count; nothing else differs
    tokens_in_map = 16 if magic == b"ZBM\x0c" else 15

    dst = bytearray() if into is None else into

    while True:
        if whole is not None:
            whole[:] = [len(dst)]
        # a stream cut short is an error, not its end: a missing header read as 0, 0, the end-of-stream marker, and a
        # stored chunk's short read was kept as it came (the engineering review's D-516)
        header = src.read(6)
        if len(header) < 6:
            raise ValueError("Truncated LZBITMAP stream: no end-of-stream chunk")
        compressed_size = int.from_bytes(header[:3], "little")
        uncompressed_size = int.from_bytes(header[3:], "little")

        if max_size is not None and len(dst) + uncompressed_size > max_size:
            raise ValueError(f"LZBITMAP stream decompresses to more than {max_size} bytes")

        if uncompressed_size == 0:
            # End of stream (Apple writes it as 6, 0: tested first, it is not a stored chunk of nothing followed by
            # the end of the data)
            break

        elif compressed_size == uncompressed_size + 6:  # chunk header size
            # Not compressed
            stored = src.read(uncompressed_size)
            if len(stored) != uncompressed_size:
                raise ValueError("Truncated LZBITMAP stored chunk")
            dst += stored

        else:
            # Compressed
            distance_offset = int.from_bytes(src.read(3), "little")
            bitmap_offset = int.from_bytes(src.read(3), "little")
            token_offset = int.from_bytes(src.read(3), "little")
            literal_offset = 15

            # Buffer the whole chunk: its 15-byte header, and the 17 bytes of its token map at its end, at least (a
            # smaller size read the same header again forever: the commit security review of cdexp/lzbitmapfix.py)
            if compressed_size < 15 + 17:
                raise ValueError(f"Invalid LZBITMAP chunk size {compressed_size}")
            src.seek(-15, io.SEEK_CUR)
            buf = memoryview(src.read(compressed_size))
            if len(buf) != compressed_size:
                raise ValueError("Truncated LZBITMAP chunk")

            # Build the bitmap/token map
            token_map = []
            bits = int.from_bytes(buf[-17:], "little")
            for i in range(tokens_in_map):
                if i < 3:
                    token_map.append((None, i))
                else:
                    token_map.append((bits & 0xFF, (bits >> 8) & 3))
                    bits >>= 10

            # Tokens are stored as nibbles, so we need to split each byte into two
            tokens = itertools.chain.from_iterable((b & 0xF, (b >> 4) & 0xF) for b in buf[token_offset:-17])

            # Initial match distance is 8, and is not reset between tokens
            distance = 8

            prev_token = None
            while uncompressed_size > 0:
                if (idx := next(tokens, None) if prev_token is None else prev_token) is None:
                    # The tokens ended before the chunk did: not the data, but part of it
                    raise ValueError("LZBITMAP chunk ends before its uncompressed size")

                if tokens_in_map == 16:
                    repeat = 1                    # version 12: every nibble a token of its own
                elif idx == 0xF:
                    # 0xF indicates a repeat count
                    raise ValueError("Invalid token index in LZBITMAP stream")
                elif (repeat := next(tokens, None)) is None:
                    # The last token of the chunk, with nothing after it
                    prev_token = None
                    repeat = 1
                elif repeat != 0xF:
                    # No repeat count, store the token for next iteration
                    prev_token = repeat
                    repeat = 1
                else:
                    # Repeat count, read and sum
                    prev_token = None
                    total = 4
                    while repeat == 0xF:
                        if (repeat := next(tokens, None)) is None:
                            raise ValueError("Truncated repeat count in LZBITMAP stream")
                        total += repeat

                        if total < repeat:
                            raise ValueError("Invalid repeat count in LZBITMAP stream")

                    repeat = total

                for _ in range(repeat):
                    bitmap, token = token_map[idx]
                    if idx < 3:
                        # Index 0, 1, 2 are special and indicate we need to read a bitmap from the bitmap region
                        bitmap = buf[bitmap_offset]
                        bitmap_offset += 1

                    if token == 1:
                        # 1-byte distance
                        distance = buf[distance_offset]
                        distance_offset += 1
                    elif token == 2:
                        # 2-byte distance
                        (distance,) = _H.unpack_from(buf, distance_offset)
                        distance_offset += 2

                    for _ in range(8):
                        if bitmap & 1:
                            # Literal
                            dst.append(buf[literal_offset])
                            literal_offset += 1
                        else:
                            # Match
                            # A distance under 8 reaches into the group being written; Apple's encoder never writes one
                            if not 8 <= distance <= len(dst):
                                raise ValueError("Invalid match distance in LZBITMAP stream")
                            dst.append(dst[-distance])

                        bitmap >>= 1
                        uncompressed_size -= 1
                        if uncompressed_size == 0:
                            break

                    if uncompressed_size == 0:
                        # The chunk is complete: the rest of a repeated token is not output
                        break

    return bytes(dst)


def patch() -> None:
    global _patched
    if _patched:
        return
    from dissect.util.compression import lzbitmap

    lzbitmap.decompress = decompress
    _patched = True
