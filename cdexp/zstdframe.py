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
