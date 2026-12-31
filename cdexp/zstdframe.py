"""One Zstandard frame decompressed, no further than a limit: for the formats that keep a block or cluster as a frame
(qcow2's zstd clusters, F2FS's and EROFS's compressed clusters). Python 3.14's compression.zstd when present, else the
`zstandard` package. Neither expands a frame past the limit, so a frame that says (or makes) more costs no more than
the limit."""

from __future__ import annotations

import io


class ZstdUnavailable(Exception):
    """Neither Python 3.14's compression.zstd nor the zstandard package is here."""


MISSING = "Zstandard needs Python 3.14, or the zstandard package (pip install -e \".[zstd]\" in the checkout)"


def decompress(data: bytes, limit: int) -> bytes:
    """The frame at the start of `data`, decompressed to at most `limit` bytes (what follows the frame is ignored).
    Raises ValueError for data that does not decode or a frame cut short before the limit, ZstdUnavailable when there
    is no decoder."""
    try:
        from compression import zstd   # Python 3.14

        engine = zstd.ZstdDecompressor()
        try:
            out = engine.decompress(data, max_length=limit)
        except zstd.ZstdError as exc:
            raise ValueError(str(exc)) from None
        if len(out) < limit and not engine.eof:
            raise ValueError(f"the frame ends after {len(out)} bytes, before its end")   # cut short, or not one
        return out
    except ImportError:
        pass
    try:
        import zstandard
    except ImportError:
        raise ZstdUnavailable(MISSING) from None
    try:
        with zstandard.ZstdDecompressor().stream_reader(io.BytesIO(data)) as reader:
            out = reader.read(limit)                   # never more than the limit
        if len(out) < limit:
            # The reader gives a frame cut short without a word. All the input made fewer bytes than the limit, so
            # decoding it once more is bounded by them, and says whether the frame came to its end.
            engine = zstandard.ZstdDecompressor().decompressobj()
            engine.decompress(data)
            if not engine.eof:
                raise ValueError(f"the frame ends after {len(out)} bytes, before its end")
    except zstandard.ZstdError as exc:
        raise ValueError(str(exc)) from None
    return out


MAX_FRAMES = 10_000             # of one file, one after another
STEP = 1 << 16


def damaged(count: int) -> str:
    """A decoder finds damage only some way after it: of what came out before, the last can be wrong too (2026-12-31: seen with
    each decoder in random damaged frames)."""
    return f"its compressed data is damaged: {count} bytes of the message came out before that was found, and the last of them can be wrong"


def frames(data: bytes, limit: int) -> tuple[bytes, str | None]:
    """Every frame of `data`, one after another, decompressed to at most `limit` bytes in all, and why that is not the whole:
    None too where the limit was reached. What came out before a damaged place is given. ZstdUnavailable with no decoder."""
    out, at, count = bytearray(), 0, 0
    try:
        from compression import zstd   # Python 3.14
    except ImportError:
        return _frames(data, limit)
    while at < len(data) and len(out) < limit:
        if count == MAX_FRAMES:
            return bytes(out), f"it is more than {MAX_FRAMES} compressed pieces"
        engine, count = zstd.ZstdDecompressor(), count + 1
        while not engine.eof and len(out) < limit:
            piece = data[at:at + STEP] if engine.needs_input else b""
            if engine.needs_input and not piece:
                return bytes(out), "its compressed data ends early"
            try:
                out += engine.decompress(piece, max_length=limit - len(out))
            except zstd.ZstdError:
                return bytes(out), damaged(len(out))
            at += len(piece)
        at -= len(engine.unused_data) if engine.eof else 0
    return bytes(out), None


def _frames(data: bytes, limit: int) -> tuple[bytes, str | None]:
    """frames() with the zstandard package."""
    try:
        import zstandard
    except ImportError:
        raise ZstdUnavailable(MISSING) from None
    out = bytearray()
    try:
        with zstandard.ZstdDecompressor().stream_reader(io.BytesIO(data), read_across_frames=True) as reader:
            # read1, not read: read keeps back what it had decoded when it comes to a damaged place
            while len(out) < limit and (piece := reader.read1(min(STEP, limit - len(out)))):
                out += piece
    except zstandard.ZstdError:
        return bytes(out), damaged(len(out))
    if len(out) >= limit:
        return bytes(out), None
    # the reader gives a frame that is cut short without a word: decoded again, which is bounded by what came out
    at, count = 0, 0
    while at < len(data):
        if count == MAX_FRAMES:
            return bytes(out), f"it is more than {MAX_FRAMES} compressed pieces, and whether the last is whole is not known"
        engine, count = zstandard.ZstdDecompressor().decompressobj(), count + 1
        while not engine.eof:
            piece = data[at:at + STEP]
            if not piece:
                return bytes(out), "its compressed data ends early"
            try:
                engine.decompress(piece)
            except zstandard.ZstdError:
                return bytes(out), damaged(len(out))
            at += len(piece)
        at -= len(engine.unused_data)
    return bytes(out), None
